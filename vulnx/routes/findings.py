"""Protected routes and JSON API for Potential Vulnerability Findings & CVE Mapping."""

from flask import Blueprint, current_app, jsonify, render_template, request
from flask_login import current_user, login_required

from ..services.assessment_service import get_assessment
from ..services.vulnerability_service import (
    FindingRequestError,
    VALID_FINDING_STATUSES,
    VALID_SEVERITIES,
    analyze_assessment_vulnerabilities,
    get_finding_for_user,
    get_finding_stats,
    list_accessible_assets,
    list_findings,
    serialize_finding,
    update_finding_status,
)

findings_bp = Blueprint("findings", __name__)


def _request_payload():
    if request.is_json:
        return request.get_json(silent=True)
    return request.form.to_dict()


@findings_bp.get("/findings")
@login_required
def findings_page():
    return render_template(
        "findings/index.html",
        assets=list_accessible_assets(current_user),
        severities=VALID_SEVERITIES,
        statuses=VALID_FINDING_STATUSES,
        stats=get_finding_stats(current_user),
    )


@findings_bp.get("/api/findings")
@login_required
def api_list_findings():
    raw_asset_id = request.args.get("asset_id", "").strip()
    asset_id = None
    if raw_asset_id:
        try:
            asset_id = int(raw_asset_id)
        except ValueError:
            return jsonify({"error": "Invalid asset_id filter."}), 400

    raw_assessment_id = request.args.get("assessment_id", "").strip()
    assessment_id = None
    if raw_assessment_id:
        try:
            assessment_id = int(raw_assessment_id)
        except ValueError:
            return jsonify({"error": "Invalid assessment_id filter."}), 400

    items = list_findings(
        user=current_user,
        severity=request.args.get("severity", ""),
        cve=request.args.get("cve", ""),
        asset_id=asset_id,
        status=request.args.get("status", ""),
        assessment_id=assessment_id,
    )
    return jsonify(
        {
            "findings": [serialize_finding(item, user=current_user) for item in items],
            "stats": get_finding_stats(current_user),
            "severities": list(VALID_SEVERITIES),
            "statuses": list(VALID_FINDING_STATUSES),
        }
    )


@findings_bp.get("/api/findings/<int:finding_id>")
@login_required
def api_get_finding(finding_id):
    try:
        finding = get_finding_for_user(current_user, finding_id)
    except FindingRequestError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    return jsonify({"finding": serialize_finding(finding, user=current_user)})


@findings_bp.route("/api/findings/<int:finding_id>/status", methods=["PATCH", "PUT"])
@login_required
def api_update_finding_status(finding_id):
    payload = _request_payload()
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid request payload."}), 400
    try:
        updated = update_finding_status(
            user=current_user,
            finding_id=finding_id,
            new_status=payload.get("status"),
        )
    except FindingRequestError as exc:
        return jsonify({"error": str(exc)}), exc.status_code

    return jsonify(
        {
            "finding": serialize_finding(updated, user=current_user),
            "stats": get_finding_stats(current_user),
        }
    )


@findings_bp.post("/api/assessments/<int:assessment_id>/analyze")
@login_required
def api_analyze_assessment(assessment_id):
    assessment = get_assessment(assessment_id)
    nvd_warnings = []
    try:
        findings = analyze_assessment_vulnerabilities(
            assessment=assessment,
            user=current_user,
            nvd_enabled=current_app.config.get("NVD_ENABLED", True),
            nvd_api_url=current_app.config.get("NVD_API_URL"),
            nvd_timeout=current_app.config.get("NVD_TIMEOUT", 6),
            nvd_api_key=current_app.config.get("NVD_API_KEY", ""),
            replace_existing=True,
            warnings_out=nvd_warnings,
        )
    except FindingRequestError as exc:
        return jsonify({"error": str(exc)}), exc.status_code

    return jsonify(
        {
            "findings": [serialize_finding(item, user=current_user) for item in findings],
            "count": len(findings),
            "nvd_warnings": nvd_warnings,
            "stats": get_finding_stats(current_user),
        }
    )
