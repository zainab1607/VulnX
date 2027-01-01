"""Protected routes and JSON API for authorized Nmap network assessments."""

from flask import Blueprint, abort, current_app, jsonify, render_template, request
from flask_login import current_user, login_required

from ..services.assessment_service import (
    AssessmentRequestError,
    get_assessment,
    get_assessment_stats,
    list_assessments,
    list_selectable_assets,
    run_assessment,
    serialize_assessment,
)
from ..services.history_service import (
    HistoryRequestError,
    build_assessment_detail_bundle,
    get_assessment_for_user,
)
from ..services.nmap_service import SCAN_PROFILES

assessments_bp = Blueprint("assessments", __name__)


def _request_payload():
    if request.is_json:
        return request.get_json(silent=True)
    return request.form.to_dict()


@assessments_bp.get("/assessments")
@login_required
def assessments_page():
    return render_template(
        "assessments/index.html",
        assets=list_selectable_assets(user=current_user),
        profiles=SCAN_PROFILES,
        stats=get_assessment_stats(user=current_user),
    )


@assessments_bp.get("/assessments/<int:assessment_id>")
@login_required
def assessment_detail_page(assessment_id):
    try:
        bundle = build_assessment_detail_bundle(current_user, assessment_id)
    except HistoryRequestError as exc:
        abort(exc.status_code)

    return render_template(
        "assessments/detail.html",
        assessment=serialize_assessment(
            bundle["assessment"],
            include_ports=True,
            include_findings=True,
            user=current_user,
        ),
        risk=bundle["risk"],
        recommendations=bundle["recommendations"],
        peer_assessments=bundle["peer_assessments"],
    )


@assessments_bp.get("/api/assessments")
@login_required
def api_list_assessments():
    raw_asset_id = request.args.get("asset_id", "").strip()
    asset_id = None
    if raw_asset_id:
        try:
            asset_id = int(raw_asset_id)
        except ValueError:
            return jsonify({"error": "Invalid asset_id filter."}), 400

    items = list_assessments(
        asset_id=asset_id,
        status=request.args.get("status", ""),
        user=current_user,
    )
    return jsonify(
        {
            "assessments": [
                serialize_assessment(item, include_ports=True) for item in items
            ],
            "stats": get_assessment_stats(user=current_user),
            "profiles": SCAN_PROFILES,
        }
    )


@assessments_bp.get("/api/assessments/<int:assessment_id>")
@login_required
def api_get_assessment(assessment_id):
    try:
        bundle = build_assessment_detail_bundle(current_user, assessment_id)
    except HistoryRequestError as exc:
        return jsonify({"error": str(exc)}), exc.status_code

    return jsonify(
        {
            "assessment": serialize_assessment(
                bundle["assessment"],
                include_ports=True,
                include_findings=True,
                user=current_user,
            ),
            "risk": bundle["risk"],
            "recommendations": bundle["recommendations"],
            "peer_assessments": bundle["peer_assessments"],
        }
    )


@assessments_bp.post("/api/assessments")
@login_required
def api_start_assessment():
    payload = _request_payload()
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid request payload."}), 400

    # Explicitly reject raw scanner flags or arbitrary target overrides.
    forbidden_fields = {"arguments", "flags", "command", "nmap_args", "raw_args", "target"}
    if forbidden_fields.intersection(payload.keys()):
        return (
            jsonify(
                {
                    "error": (
                        "Custom Nmap arguments, shell commands, and arbitrary targets "
                        "are not permitted. Select an authorized registered asset and "
                        "predefined profile."
                    )
                }
            ),
            400,
        )

    try:
        assessment = run_assessment(
            user=current_user,
            asset_id=payload.get("asset_id"),
            scan_profile=payload.get("scan_profile", "quick"),
            nmap_path=current_app.config.get("NMAP_PATH"),
            timeout=current_app.config.get("SCAN_TIMEOUT", 120),
            allowed_targets=current_app.config.get("ALLOWED_SCAN_TARGETS", ""),
            nvd_enabled=current_app.config.get("NVD_ENABLED", True),
            nvd_api_url=current_app.config.get("NVD_API_URL"),
            nvd_timeout=current_app.config.get("NVD_TIMEOUT", 6),
            nvd_api_key=current_app.config.get("NVD_API_KEY", ""),
        )
    except AssessmentRequestError as exc:
        return jsonify({"error": str(exc)}), exc.status_code

    serialized = serialize_assessment(
        assessment, include_ports=True, include_findings=True, user=current_user
    )
    stats = get_assessment_stats(user=current_user)

    if assessment.status == "Failed":
        return (
            jsonify(
                {
                    "error": assessment.error_message or "Assessment failed.",
                    "assessment": serialized,
                    "stats": stats,
                }
            ),
            502,
        )

    return (
        jsonify(
            {
                "assessment": serialized,
                "stats": stats,
                "nvd_warnings": getattr(assessment, "_nvd_warnings", []),
            }
        ),
        201,
    )
