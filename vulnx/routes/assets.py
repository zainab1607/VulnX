"""Protected routes and JSON API for Network Asset Management."""

from flask import Blueprint, jsonify, render_template, request
from flask_login import current_user, login_required

from ..services.asset_service import (
    VALID_ASSET_TYPES,
    VALID_ENVIRONMENTS,
    can_modify_asset,
    create_asset,
    delete_asset,
    get_asset,
    get_asset_stats,
    list_assets,
    serialize_asset,
    update_asset,
    validate_asset_payload,
)

assets_bp = Blueprint("assets", __name__)


def _request_payload():
    if request.is_json:
        return request.get_json(silent=True)
    return request.form.to_dict()


@assets_bp.get("/assets")
@login_required
def assets_page():
    return render_template(
        "assets/index.html",
        asset_types=VALID_ASSET_TYPES,
        environments=VALID_ENVIRONMENTS,
        stats=get_asset_stats(user=current_user),
    )


@assets_bp.get("/api/assets")
@login_required
def api_list_assets():
    assets = list_assets(
        search=request.args.get("search", ""),
        asset_type=request.args.get("asset_type", ""),
        environment=request.args.get("environment", ""),
        authorization=request.args.get("authorization", ""),
        user=current_user,
    )
    return jsonify(
        {
            "assets": [serialize_asset(item, current_user) for item in assets],
            "stats": get_asset_stats(user=current_user),
            "asset_types": list(VALID_ASSET_TYPES),
            "environments": list(VALID_ENVIRONMENTS),
        }
    )


@assets_bp.get("/api/assets/<int:asset_id>")
@login_required
def api_get_asset(asset_id):
    asset = get_asset(asset_id)
    if asset is None:
        return jsonify({"error": "Asset not found."}), 404
    if not can_modify_asset(current_user, asset):
        return jsonify({"error": "You do not have permission to view this asset."}), 403
    return jsonify({"asset": serialize_asset(asset, current_user)})


@assets_bp.post("/api/assets")
@login_required
def api_create_asset():
    cleaned, error = validate_asset_payload(_request_payload())
    if error:
        return jsonify({"error": error}), 400
    asset = create_asset(current_user, cleaned)
    return (
        jsonify(
            {
                "asset": serialize_asset(asset, current_user),
                "stats": get_asset_stats(user=current_user),
            }
        ),
        201,
    )


@assets_bp.put("/api/assets/<int:asset_id>")
@login_required
def api_update_asset(asset_id):
    asset = get_asset(asset_id)
    if asset is None:
        return jsonify({"error": "Asset not found."}), 404
    if not can_modify_asset(current_user, asset):
        return jsonify({"error": "You do not have permission to edit this asset."}), 403

    cleaned, error = validate_asset_payload(_request_payload())
    if error:
        return jsonify({"error": error}), 400
    updated = update_asset(current_user, asset, cleaned)
    return jsonify(
        {
            "asset": serialize_asset(updated, current_user),
            "stats": get_asset_stats(user=current_user),
        }
    )


@assets_bp.delete("/api/assets/<int:asset_id>")
@login_required
def api_delete_asset(asset_id):
    asset = get_asset(asset_id)
    if asset is None:
        return jsonify({"error": "Asset not found."}), 404
    if not can_modify_asset(current_user, asset):
        return jsonify({"error": "You do not have permission to delete this asset."}), 403

    delete_asset(current_user, asset)
    return jsonify(
        {"deleted": True, "id": asset_id, "stats": get_asset_stats(user=current_user)}
    )
