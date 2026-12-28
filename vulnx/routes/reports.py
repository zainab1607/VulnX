"""Protected routes for Security Reports & CSV / JSON / Printable Exports."""

import json

from flask import Blueprint, Response, abort, render_template
from flask_login import current_user, login_required

from ..services.history_service import HistoryRequestError, list_assessment_history
from ..services.report_service import (
    assessment_report_to_csv,
    build_assessment_report,
    build_workspace_report,
    log_report_export,
    workspace_report_to_csv,
)
from ..services.risk_service import build_risk_overview

reports_bp = Blueprint("reports", __name__)


@reports_bp.get("/reports")
@login_required
def reports_page():
    assessments = list_assessment_history(user=current_user)
    overview = build_risk_overview(current_user)
    return render_template(
        "reports/index.html",
        assessments=assessments,
        summary=overview["summary"],
    )


@reports_bp.get("/reports/assessment/<int:assessment_id>/print")
@login_required
def assessment_printable_report(assessment_id):
    try:
        report = build_assessment_report(current_user, assessment_id)
    except HistoryRequestError as exc:
        abort(exc.status_code)
    return render_template("reports/printable.html", report=report, mode="assessment")


@reports_bp.get("/reports/assessment/<int:assessment_id>/export.csv")
@login_required
def export_assessment_csv(assessment_id):
    try:
        report = build_assessment_report(current_user, assessment_id)
    except HistoryRequestError as exc:
        abort(exc.status_code)

    csv_body = assessment_report_to_csv(report)
    log_report_export(
        current_user,
        "assessment",
        "csv",
        f"Assessment #{assessment_id} ({report['assessment']['asset_name']})",
    )
    return Response(
        csv_body,
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="vulnx_assessment_{assessment_id}.csv"'
        },
    )


@reports_bp.get("/reports/assessment/<int:assessment_id>/export.json")
@login_required
def export_assessment_json(assessment_id):
    try:
        report = build_assessment_report(current_user, assessment_id)
    except HistoryRequestError as exc:
        abort(exc.status_code)

    json_body = json.dumps(report, indent=2)
    log_report_export(
        current_user,
        "assessment",
        "json",
        f"Assessment #{assessment_id} ({report['assessment']['asset_name']})",
    )
    return Response(
        json_body,
        mimetype="application/json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="vulnx_assessment_{assessment_id}.json"'
        },
    )


@reports_bp.get("/reports/workspace/print")
@login_required
def workspace_printable_report():
    report = build_workspace_report(current_user)
    return render_template("reports/printable.html", report=report, mode="workspace")


@reports_bp.get("/reports/workspace/export.csv")
@login_required
def export_workspace_csv():
    report = build_workspace_report(current_user)
    csv_body = workspace_report_to_csv(report)
    log_report_export(current_user, "workspace", "csv", "all accessible assets")
    return Response(
        csv_body,
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="vulnx_workspace_findings.csv"'
        },
    )


@reports_bp.get("/reports/workspace/export.json")
@login_required
def export_workspace_json():
    report = build_workspace_report(current_user)
    json_body = json.dumps(report, indent=2)
    log_report_export(current_user, "workspace", "json", "all accessible assets")
    return Response(
        json_body,
        mimetype="application/json; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="vulnx_workspace_report.json"'
        },
    )
