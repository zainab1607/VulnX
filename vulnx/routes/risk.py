"""Protected routes and JSON API for Risk Classification & Security Recommendations."""

from flask import Blueprint, jsonify, render_template, request
from flask_login import current_user, login_required

from ..services.recommendation_service import (
    PRIORITY_ORDER,
    generate_recommendations,
)
from ..services.risk_service import RISK_LEVELS, build_risk_overview
from ..services.vulnerability_service import VALID_FINDING_STATUSES

risk_bp = Blueprint("risk", __name__)


def _serialize_risk_overview(user):
    overview = build_risk_overview(user)
    recommendations = generate_recommendations(
        user=user, findings=overview["findings"]
    )
    return {
        "summary": overview["summary"],
        "distribution": overview["distribution"],
        "asset_risks": overview["asset_risks"],
        "highest_risk_assets": overview["highest_risk_assets"],
        "assessment_summaries": overview["assessment_summaries"],
        "recommendations": recommendations,
    }


@risk_bp.get("/risk")
@login_required
def risk_overview_page():
    data = _serialize_risk_overview(current_user)
    return render_template(
        "risk/index.html",
        overview=data,
        risk_levels=RISK_LEVELS,
        priorities=list(PRIORITY_ORDER.keys()),
        statuses=VALID_FINDING_STATUSES,
    )


@risk_bp.get("/api/risk/overview")
@login_required
def api_risk_overview():
    return jsonify(_serialize_risk_overview(current_user))


@risk_bp.get("/api/risk/recommendations")
@login_required
def api_risk_recommendations():
    raw_asset_id = request.args.get("asset_id", "").strip()
    asset_id = None
    if raw_asset_id:
        try:
            asset_id = int(raw_asset_id)
        except ValueError:
            return jsonify({"error": "Invalid asset_id filter."}), 400

    overview = build_risk_overview(current_user)
    items = generate_recommendations(
        user=current_user,
        findings=overview["findings"],
        risk_level=request.args.get("risk_level", ""),
        priority=request.args.get("priority", ""),
        status=request.args.get("status", ""),
        asset_id=asset_id,
    )
    return jsonify({"recommendations": items, "count": len(items)})
