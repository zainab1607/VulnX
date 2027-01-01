"""Protected routes and JSON API for persistent workspace records."""

from flask import Blueprint, jsonify, render_template, request
from flask_login import current_user, login_required

from .services.record_service import (
    DEFAULT_CATEGORIES,
    VALID_SEVERITIES,
    VALID_STATUSES,
    can_modify_record,
    create_record,
    delete_record,
    get_record,
    list_records,
    serialize_record,
    update_record,
    validate_record_payload,
)

records_ui = Blueprint("records_ui", __name__)


def _request_payload():
    if request.is_json:
        return request.get_json(silent=True)
    return request.form.to_dict()


@records_ui.get("/records")
@login_required
def records_page():
    return render_template(
        "records/index.html",
        categories=DEFAULT_CATEGORIES,
        severities=VALID_SEVERITIES,
        statuses=VALID_STATUSES,
    )


@records_ui.get("/api/records")
@login_required
def api_list_records():
    records = list_records(
        search=request.args.get("search", ""),
        category=request.args.get("category", ""),
        severity=request.args.get("severity", ""),
        status=request.args.get("status", ""),
        user=current_user,
    )
    return jsonify(
        {
            "records": [serialize_record(item, current_user) for item in records],
            "categories": list(DEFAULT_CATEGORIES),
            "severities": list(VALID_SEVERITIES),
            "statuses": list(VALID_STATUSES),
        }
    )


@records_ui.get("/api/records/<int:record_id>")
@login_required
def api_get_record(record_id):
    record = get_record(record_id)
    if record is None:
        return jsonify({"error": "Record not found."}), 404
    if not can_modify_record(current_user, record):
        return jsonify({"error": "You do not have permission to view this record."}), 403
    return jsonify({"record": serialize_record(record, current_user)})


@records_ui.post("/api/records")
@login_required
def api_create_record():
    cleaned, error = validate_record_payload(_request_payload())
    if error:
        return jsonify({"error": error}), 400
    record = create_record(current_user, cleaned)
    return jsonify({"record": serialize_record(record, current_user)}), 201


@records_ui.put("/api/records/<int:record_id>")
@login_required
def api_update_record(record_id):
    record = get_record(record_id)
    if record is None:
        return jsonify({"error": "Record not found."}), 404
    if not can_modify_record(current_user, record):
        return jsonify({"error": "You do not have permission to edit this record."}), 403

    cleaned, error = validate_record_payload(_request_payload())
    if error:
        return jsonify({"error": error}), 400
    updated = update_record(current_user, record, cleaned)
    return jsonify({"record": serialize_record(updated, current_user)})


@records_ui.delete("/api/records/<int:record_id>")
@login_required
def api_delete_record(record_id):
    record = get_record(record_id)
    if record is None:
        return jsonify({"error": "Record not found."}), 404
    if not can_modify_record(current_user, record):
        return jsonify({"error": "You do not have permission to delete this record."}), 403

    delete_record(current_user, record)
    return jsonify({"deleted": True, "id": record_id})
