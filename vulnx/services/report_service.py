"""Report generation and CSV/JSON/Printable exports for VulnX."""

import csv
import io
from datetime import datetime, timezone

from ..extensions import db
from ..models import Activity
from .history_service import (
    HistoryRequestError,
    build_assessment_detail_bundle,
    list_assessment_history,
)
from .recommendation_service import generate_recommendations
from .risk_service import build_risk_overview, classify_risk_level

POTENTIAL_DISCLAIMER = (
    "Potential Vulnerabilities Notice: CVE findings in this report are mapped "
    "from detected service names and version banners. A banner match alone does "
    "not prove exploitability; verify OS vendor patches and configurations manually."
)


def _safe_csv_cell(value):
    """Prevent spreadsheet formula injection on untrusted text cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "@"):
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


def build_workspace_report(user):
    """Build a complete workspace security summary report scoped to user ownership."""
    overview = build_risk_overview(user)
    recommendations = generate_recommendations(
        user=user, findings=overview["findings"]
    )
    history = list_assessment_history(user=user)
    return {
        "report_type": "Workspace Security Summary Report",
        "generated_at": datetime.now(timezone.utc).strftime("%d %b %Y, %H:%M UTC"),
        "generated_by": user.full_name,
        "disclaimer": POTENTIAL_DISCLAIMER,
        "summary": overview["summary"],
        "asset_risks": overview["asset_risks"],
        "assessments": history,
        "recommendations": recommendations,
    }


def assessment_report_to_csv(report):
    """Serialize an assessment report's ports and findings into CSV text."""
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
            "Finding Title",
            "CVSS Score",
            "Risk Level",
            "Status",
            "Source",
            "Recommended Remediation",
        ]
    )

    assess = report["assessment"]
    findings = report["findings"]
    if findings:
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
                    _safe_csv_cell(f.get("title")),
                    "" if f.get("cvss_score") is None else f"{f['cvss_score']:.1f}",
                    risk_level,
                    _safe_csv_cell(f.get("status")),
                    _safe_csv_cell(f.get("source")),
                    _safe_csv_cell(f.get("remediation")),
                ]
            )
    else:
        for p in report["ports"]:
            writer.writerow(
                [
                    assess["id"],
                    _safe_csv_cell(assess["asset_name"]),
                    _safe_csv_cell(assess["target"]),
                    p["port_number"],
                    _safe_csv_cell(p["service"]),
                    _safe_csv_cell(p["full_version"]),
                    "",
                    "Discovered Open/Recorded Port (No CVE Mapped)",
                    "",
                    "Informational",
                    p["state"],
                    "Nmap",
                    "",
                ]
            )
    return output.getvalue()


def workspace_report_to_csv(report):
    """Serialize workspace security recommendations & findings into CSV text."""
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
            "Title",
            "CVSS Score",
            "Risk Level",
            "Priority",
            "Status",
            "Recommended Remediation",
        ]
    )
    for rec in report["recommendations"]:
        writer.writerow(
            [
                rec["assessment_id"],
                _safe_csv_cell(rec["asset_name"]),
                _safe_csv_cell(rec["asset_target"]),
                rec.get("port_number") or "",
                _safe_csv_cell(rec["affected_service"]),
                _safe_csv_cell(rec.get("cve_id") or ""),
                _safe_csv_cell(rec["title"]),
                "" if rec.get("cvss_score") is None else f"{rec['cvss_score']:.1f}",
                rec["risk_level"],
                rec["priority"],
                rec["status"],
                _safe_csv_cell(rec["remediation"]),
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
