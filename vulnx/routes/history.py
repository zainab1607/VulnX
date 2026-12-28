"""Protected routes and JSON API for Assessment History & Scan Comparison."""

from flask import Blueprint, jsonify, render_template, request
from flask_login import current_user, login_required

from ..services.history_service import (
    HistoryRequestError,
    compare_assessments,
    list_assessment_history,
)
from ..services.vulnerability_service import list_accessible_assets

history_bp = Blueprint("history", __name__)

VALID_ASSESSMENT_STATUSES = ("Completed", "Running", "Failed", "Pending")


@history_bp.get("/history")
@login_required
def history_page():
    items = list_assessment_history(user=current_user)
    assets = list_accessible_assets(current_user)
    return render_template(
        "history/index.html",
        history=items,
        assets=assets,
        statuses=VALID_ASSESSMENT_STATUSES,
    )


@history_bp.get("/history/compare")
@login_required
def compare_page():
    items = list_assessment_history(user=current_user)
    assets = list_accessible_assets(current_user)

    baseline_id = request.args.get("baseline_id", "").strip()
    current_id = request.args.get("current_id", "").strip()
    selected_asset_id = request.args.get("asset_id", "").strip()

    comparison = None
    error = None
    if baseline_id and current_id:
        try:
            comparison = compare_assessments(
                user=current_user,
                baseline_id=baseline_id,
                current_id=current_id,
            )
            selected_asset_id = str(comparison["asset"]["id"])
        except HistoryRequestError as exc:
            error = str(exc)

    return render_template(
        "history/compare.html",
        assessments=items,
        assets=assets,
        comparison=comparison,
        error=error,
        selected_asset_id=selected_asset_id,
        selected_baseline_id=baseline_id,
        selected_current_id=current_id,
    )


@history_bp.get("/api/history")
@login_required
def api_list_history():
    raw_asset_id = request.args.get("asset_id", "").strip()
    asset_id = None
    if raw_asset_id:
        try:
            asset_id = int(raw_asset_id)
        except ValueError:
            return jsonify({"error": "Invalid asset_id filter."}), 400

    try:
        items = list_assessment_history(
            user=current_user,
            search=request.args.get("search", ""),
            asset_id=asset_id,
            status=request.args.get("status", ""),
            date_from=request.args.get("date_from", ""),
            date_to=request.args.get("date_to", ""),
        )
    except HistoryRequestError as exc:
        return jsonify({"error": str(exc)}), exc.status_code

    return jsonify({"history": items, "count": len(items)})


@history_bp.get("/api/history/compare")
@login_required
def api_compare_assessments():
    baseline_id = request.args.get("baseline_id")
    current_id = request.args.get("current_id")
    try:
        result = compare_assessments(
            user=current_user,
            baseline_id=baseline_id,
            current_id=current_id,
        )
    except HistoryRequestError as exc:
        return jsonify({"error": str(exc)}), exc.status_code

    return jsonify(result)
