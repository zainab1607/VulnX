"""Report generation and CSV/JSON/Printable exports for VulnX."""

import csv
import io
from datetime import datetime, timezone

from sqlalchemy.orm import joinedload

from ..extensions import db
from ..models import Activity, Assessment, Asset, PortResult
from .history_service import (
    HistoryRequestError,
    build_assessment_detail_bundle,
    list_assessment_history,
)
from .recommendation_service import generate_recommendations
from .risk_service import (
    _latest_completed_assessments_by_asset,
    _scoped_assessments,
    build_risk_overview,
    classify_risk_level,
)

POTENTIAL_DISCLAIMER = (
    "Potential Vulnerabilities Notice: CVE findings in this report are mapped "
    "from detected service names and version banners. A banner match alone does "
    "not prove exploitability; verify OS vendor patches and configurations manually."
)


def _safe_csv_cell(value):
    """Prevent spreadsheet formula injection on untrusted text cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def log_report_export(user, report_type, fmt, target_label):
    """Record report export actions in the workspace Activity audit trail."""
    if user is None or not user.is_authenticated:
        return
    db.session.add(
        Activity(
            user_id=user.id,
            action="Report Exported",
            description=(
                f"Exported {report_type} report ({fmt.upper()}) for {target_label}."
            ),
        )
    )
    db.session.commit()


def build_assessment_report(user, assessment_id):
    """Build a complete, authorization-checked report bundle for one assessment."""
    bundle = build_assessment_detail_bundle(user, assessment_id)
    assessment = bundle["assessment"]
    ports = [
        {
            "port_number": p.port_number,
            "protocol": p.protocol,
            "state": p.state,
            "service": p.service,
            "product": p.product,
            "version": p.version,
            "extra_info": p.extra_info,
            "full_version": p.full_version,
        }
        for p in assessment.port_results
    ]
    return {
        "report_type": "Assessment Security Report",
        "generated_at": datetime.now(timezone.utc).strftime("%d %b %Y, %H:%M UTC"),
        "generated_by": user.full_name,
        "disclaimer": POTENTIAL_DISCLAIMER,
        "assessment": bundle["summary"],
        "risk": bundle["risk"],
        "ports": ports,
        "findings": bundle["findings"],
        "recommendations": bundle["recommendations"],
    }


def _build_workspace_open_ports(user):
    """Return open ports from each asset's latest completed assessment."""
    assessments = _scoped_assessments(user)
    latest_by_asset = _latest_completed_assessments_by_asset(assessments)
    latest_ids = [a.id for a in latest_by_asset.values()]
    if not latest_ids:
        return []

    rows = (
        PortResult.query.options(
            joinedload(PortResult.assessment).joinedload(Assessment.asset)
        )
        .filter(
            PortResult.assessment_id.in_(latest_ids),
            PortResult.state == "open",
        )
        .order_by(PortResult.assessment_id.desc(), PortResult.port_number.asc())
        .all()
    )
    inventory = []
    for port in rows:
        assessment = port.assessment
        asset = assessment.asset if assessment else None
        inventory.append(
            {
                "assessment_id": port.assessment_id,
                "asset_id": asset.id if asset else None,
                "asset_name": asset.name if asset else "Removed Asset",
                "asset_target": asset.target if asset else (assessment.target if assessment else ""),
                "port_number": port.port_number,
                "protocol": port.protocol,
                "state": port.state,
                "service": port.service,
                "product": port.product,
                "version": port.version,
                "full_version": port.full_version,
            }
        )
    return inventory


def build_workspace_report(user):
    """Build a complete workspace security summary report scoped to user ownership."""
    overview = build_risk_overview(user)
    recommendations = generate_recommendations(
        user=user, findings=overview["findings"]
    )
    history = list_assessment_history(user=user)
    open_ports = _build_workspace_open_ports(user)
    return {
        "report_type": "Workspace Security Summary Report",
        "generated_at": datetime.now(timezone.utc).strftime("%d %b %Y, %H:%M UTC"),
        "generated_by": user.full_name,
        "disclaimer": POTENTIAL_DISCLAIMER,
        "summary": overview["summary"],
        "asset_risks": overview["asset_risks"],
        "open_ports": open_ports,
        "assessments": history,
        "recommendations": recommendations,
    }


def assessment_report_to_csv(report):
    """Serialize an assessment report's findings and all discovered open ports into CSV text."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "Assessment ID",
            "Asset Name",
            "Target",
            "Port",
            "Service",
            "Detected Version",
            "CVE ID",
            "Classification",
            "Finding Title",
            "CVSS Score",
            "CVSS Version",
            "CVSS Vector",
            "Risk Level",
            "Status",
            "Source",
            "Recommended Remediation",
        ]
    )

    assess = report["assessment"]
    findings = report["findings"]
    ports = report["ports"]
    ports_with_findings = {
        f.get("port_number") for f in findings if f.get("port_number") is not None
    }

    for f in findings:
        risk_level = classify_risk_level(f.get("cvss_score"))
        writer.writerow(
            [
                assess["id"],
                _safe_csv_cell(assess["asset_name"]),
                _safe_csv_cell(assess["target"]),
                f.get("port_number") or "",
                _safe_csv_cell(f.get("affected_service")),
                _safe_csv_cell(f.get("affected_version")),
                _safe_csv_cell(f.get("cve_id")),
                _safe_csv_cell(f.get("verification_status") or "Potential"),
                _safe_csv_cell(f.get("title")),
                "" if f.get("cvss_score") is None else f"{f['cvss_score']:.1f}",
                _safe_csv_cell(f.get("cvss_version") or ""),
                _safe_csv_cell(f.get("cvss_vector") or ""),
                risk_level,
                _safe_csv_cell(f.get("status")),
                _safe_csv_cell(f.get("source")),
                _safe_csv_cell(f.get("remediation")),
            ]
        )

    # Always include discovered open ports that have no mapped CVE so open-port inventory is never dropped.
    unmapped_open_ports = [
        p for p in ports if p.get("state") == "open" and p.get("port_number") not in ports_with_findings
    ]
    rows_to_append = unmapped_open_ports if (findings or unmapped_open_ports) else ports
    for p in rows_to_append:
        label = (
            "Discovered Open Port (No CVE Mapped)"
            if p.get("state") == "open"
            else "Recorded Port (No CVE Mapped)"
        )
        writer.writerow(
            [
                assess["id"],
                _safe_csv_cell(assess["asset_name"]),
                _safe_csv_cell(assess["target"]),
                p["port_number"],
                _safe_csv_cell(p["service"]),
                _safe_csv_cell(p["full_version"]),
                "",
                "Port Inventory",
                label,
                "",
                "",
                "",
                "Informational",
                _safe_csv_cell(p["state"]),
                "Nmap",
                "",
            ]
        )
    return output.getvalue()


def workspace_report_to_csv(report):
    """Serialize workspace security recommendations and unmapped open ports into CSV text."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "Assessment ID",
            "Asset Name",
            "Target",
            "Port",
            "Service",
            "CVE ID",
            "Classification",
            "Title",
            "CVSS Score",
            "CVSS Version",
            "Risk Level",
            "Priority",
            "Status",
            "Recommended Remediation",
        ]
    )
    covered_ports = set()
    for rec in report["recommendations"]:
        if rec.get("asset_id") and rec.get("port_number"):
            covered_ports.add((rec["asset_id"], rec["port_number"]))
        writer.writerow(
            [
                rec["assessment_id"],
                _safe_csv_cell(rec["asset_name"]),
                _safe_csv_cell(rec["asset_target"]),
                rec.get("port_number") or "",
                _safe_csv_cell(rec["affected_service"]),
                _safe_csv_cell(rec.get("cve_id") or ""),
                _safe_csv_cell(rec.get("verification_status") or "Potential"),
                _safe_csv_cell(rec["title"]),
                "" if rec.get("cvss_score") is None else f"{rec['cvss_score']:.1f}",
                _safe_csv_cell(rec.get("cvss_version") or ""),
                rec["risk_level"],
                rec["priority"],
                _safe_csv_cell(rec["status"]),
                _safe_csv_cell(rec["remediation"]),
            ]
        )
    for port in report.get("open_ports") or []:
        if (port.get("asset_id"), port.get("port_number")) in covered_ports:
            continue
        writer.writerow(
            [
                port["assessment_id"],
                _safe_csv_cell(port["asset_name"]),
                _safe_csv_cell(port["asset_target"]),
                port["port_number"],
                _safe_csv_cell(port["service"]),
                "",
                "Port Inventory",
                _safe_csv_cell(f"Discovered Open Port ({port['full_version']})"),
                "",
                "",
                "Informational",
                "Info",
                _safe_csv_cell(port["state"]),
                "Review exposed service necessity and restrict network access if unused.",
            ]
        )
    return output.getvalue()


__all__ = [
    "HistoryRequestError",
    "POTENTIAL_DISCLAIMER",
    "assessment_report_to_csv",
    "build_assessment_report",
    "build_workspace_report",
    "log_report_export",
    "workspace_report_to_csv",
]
