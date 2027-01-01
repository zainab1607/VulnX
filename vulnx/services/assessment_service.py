"""Authorization policy, orchestration, and persistence for network assessments."""

import ipaddress
from datetime import datetime, timezone

from sqlalchemy import func
from sqlalchemy.orm import joinedload

from ..extensions import db
from ..models import Activity, Assessment, Asset, PortResult
from .asset_service import is_eligible_for_assessment, validate_target
from .cve_service import DEFAULT_NVD_API_URL
from .nmap_service import NmapExecutionError, SCAN_PROFILES, execute_tcp_service_scan
from .vulnerability_service import (
    analyze_assessment_vulnerabilities,
    can_access_asset,
    serialize_finding,
)

SAFE_LAB_SUFFIXES = (".local", ".lan", ".lab", ".internal", ".home.arpa")


class AssessmentRequestError(ValueError):
    """Raised when an assessment request fails validation or authorization."""

    def __init__(self, message, status_code=400):
        super().__init__(message)
        self.status_code = status_code


def _parse_allowed_targets(allowed_targets_setting):
    if not allowed_targets_setting:
        return set()
    if isinstance(allowed_targets_setting, (list, tuple, set)):
        items = allowed_targets_setting
    else:
        items = str(allowed_targets_setting).split(",")
    return {item.strip().lower() for item in items if item and item.strip()}


def validate_assessment_target(raw_target, allowed_targets=None):
    """Re-validate a target immediately before scanning and block public hosts.

    Only localhost, private RFC1918/RFC4193 lab IPs, safe local lab hostnames,
    or explicitly configured ALLOWED_SCAN_TARGETS are permitted.
    """
    normalized, error = validate_target(raw_target)
    if error:
        return None, error

    allowlist = _parse_allowed_targets(allowed_targets)
    if normalized.lower() in allowlist:
        return normalized, None

    try:
        ip_obj = ipaddress.ip_address(normalized)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if ip_obj.is_loopback or (
            ip_obj.is_private
            and not ip_obj.is_multicast
            and not ip_obj.is_unspecified
            and not ip_obj.is_reserved
        ):
            return normalized, None
        return (
            None,
            "Assessments are restricted to localhost, private lab networks, "
            "or explicitly allowlisted targets. Public IP addresses are blocked.",
        )

    lowered = normalized.lower()
    if lowered == "localhost" or lowered.endswith(SAFE_LAB_SUFFIXES):
        return normalized, None

    return (
        None,
        "Assessments are restricted to localhost, internal lab hostnames "
        "(.local, .lan, .lab, .internal), or explicitly allowlisted targets.",
    )


def _format_dt(value):
    return value.strftime("%d %b %Y, %H:%M:%S") if value else ""


def _duration_seconds(started_at, completed_at):
    if not started_at or not completed_at:
        return None
    s = started_at.replace(tzinfo=timezone.utc) if started_at.tzinfo is None else started_at
    c = completed_at.replace(tzinfo=timezone.utc) if completed_at.tzinfo is None else completed_at
    return max(0, int((c - s).total_seconds()))


def serialize_port(port):
    return {
        "id": port.id,
        "port_number": port.port_number,
        "protocol": port.protocol,
        "state": port.state,
        "service": port.service,
        "product": port.product,
        "version": port.version,
        "extra_info": port.extra_info,
        "full_version": port.full_version,
    }


def serialize_assessment(assessment, include_ports=True, include_findings=False, user=None):
    ports = list(assessment.port_results) if assessment.port_results else []
    findings = list(assessment.findings) if assessment.findings else []
    open_ports = [p for p in ports if p.state == "open"]
    profile_info = SCAN_PROFILES.get(assessment.scan_profile, {})
    data = {
        "id": assessment.id,
        "asset_id": assessment.asset_id,
        "asset_name": assessment.asset.name if assessment.asset else "Removed Asset",
        "asset_type": assessment.asset.asset_type if assessment.asset else "",
        "asset_environment": assessment.asset.environment if assessment.asset else "",
        "target": assessment.target,
        "scan_profile": assessment.scan_profile,
        "scan_profile_label": profile_info.get("label", assessment.scan_profile),
        "status": assessment.status,
        "owner": assessment.owner.full_name if assessment.owner else "Unknown",
        "started_at": _format_dt(assessment.started_at),
        "completed_at": _format_dt(assessment.completed_at),
        "duration_seconds": _duration_seconds(
            assessment.started_at, assessment.completed_at
        ),
        "total_ports": len(ports),
        "open_ports": len(open_ports),
        "findings_count": len(findings),
        "error_message": assessment.error_message or "",
    }
    if include_ports:
        data["ports"] = [serialize_port(p) for p in ports]
    if include_findings:
        data["findings"] = [serialize_finding(f, user=user) for f in findings]
    return data


def get_assessment_stats(user=None):
    assess_query = db.session.query(Assessment).join(Asset, Assessment.asset_id == Asset.id)
    port_query = (
        db.session.query(PortResult)
        .join(Assessment, PortResult.assessment_id == Assessment.id)
        .join(Asset, Assessment.asset_id == Asset.id)
    )
    if user is not None and user.role != "admin":
        assess_query = assess_query.filter(Asset.owner_id == user.id)
        port_query = port_query.filter(Asset.owner_id == user.id)

    total = assess_query.count()
    completed = assess_query.filter(Assessment.status == "Completed").count()
    failed = assess_query.filter(Assessment.status == "Failed").count()
    open_ports = port_query.filter(PortResult.state == "open").count()
    return {
        "total": total,
        "completed": completed,
        "failed": failed,
        "open_ports": open_ports,
    }


def list_assessments(asset_id=None, status="", user=None):
    query = (
        Assessment.query.options(
            joinedload(Assessment.asset),
            joinedload(Assessment.owner),
            joinedload(Assessment.port_results),
            joinedload(Assessment.findings),
        )
        .join(Asset, Assessment.asset_id == Asset.id)
    )
    if user is not None and user.role != "admin":
        query = query.filter(Asset.owner_id == user.id)
    if asset_id is not None:
        query = query.filter(Assessment.asset_id == asset_id)
    if status.strip():
        query = query.filter(Assessment.status == status.strip())
    return query.order_by(Assessment.started_at.desc(), Assessment.id.desc()).all()


def get_assessment(assessment_id):
    return (
        Assessment.query.options(
            joinedload(Assessment.asset),
            joinedload(Assessment.owner),
            joinedload(Assessment.port_results),
            joinedload(Assessment.findings),
        )
        .filter(Assessment.id == assessment_id)
        .first()
    )


def list_selectable_assets(user=None):
    """Return registered assets scoped to the user (or all for admin), authorized first."""
    query = Asset.query.options(joinedload(Asset.owner))
    if user is not None and user.role != "admin":
        query = query.filter(Asset.owner_id == user.id)
    return query.order_by(Asset.is_authorized.desc(), Asset.name.asc()).all()


def run_assessment(
    user,
    asset_id,
    scan_profile="quick",
    nmap_path=None,
    timeout=120,
    allowed_targets=None,
    scanner_runner=None,
    nvd_enabled=False,
    nvd_api_url=DEFAULT_NVD_API_URL,
    nvd_timeout=6,
    nvd_api_key="",
    http_opener=None,
):
    """Validate authorization/target, run conservative Nmap scan, and persist results."""
    try:
        parsed_asset_id = int(asset_id)
    except (TypeError, ValueError) as exc:
        raise AssessmentRequestError("Select a valid registered asset.", 400) from exc

    asset = db.session.get(Asset, parsed_asset_id)
    if asset is None:
        raise AssessmentRequestError("Selected asset was not found.", 404)

    if not can_access_asset(user, asset):
        raise AssessmentRequestError(
            "You do not have permission to assess this asset.", 403
        )

    if not is_eligible_for_assessment(asset):
        raise AssessmentRequestError(
            "This asset is not explicitly authorized for assessment. "
            "Confirm authorization in Network Assets first.",
            403,
        )

    profile_key = str(scan_profile or "quick").strip().lower()
    if profile_key not in SCAN_PROFILES:
        raise AssessmentRequestError(
            f"Invalid scan profile. Choose one of: {', '.join(SCAN_PROFILES.keys())}.",
            400,
        )

    validated_target, target_error = validate_assessment_target(
        asset.target, allowed_targets=allowed_targets
    )
    if target_error:
        raise AssessmentRequestError(target_error, 400)

    started_at = datetime.now(timezone.utc)
    assessment = Assessment(
        asset_id=asset.id,
        owner_id=user.id,
        target=validated_target,
        scan_profile=profile_key,
        status="Running",
        started_at=started_at,
    )
    db.session.add(assessment)
    db.session.flush()
    db.session.add(
        Activity(
            user_id=user.id,
            action="Assessment Started",
            description=(
                f"Started {profile_key} network assessment on "
                f"'{asset.name}' ({validated_target})."
            ),
        )
    )
    db.session.commit()

    runner = scanner_runner or execute_tcp_service_scan
    try:
        discovered_ports = runner(
            target=validated_target,
            scan_profile=profile_key,
            nmap_path=nmap_path,
            timeout=timeout,
        )
    except NmapExecutionError as exc:
        assessment.status = "Failed"
        assessment.completed_at = datetime.now(timezone.utc)
        assessment.error_message = str(exc)
        db.session.add(
            Activity(
                user_id=user.id,
                action="Assessment Failed",
                description=(
                    f"Assessment #{assessment.id} on '{asset.name}' "
                    f"({validated_target}) failed: {exc}"
                ),
            )
        )
        db.session.commit()
        return get_assessment(assessment.id)

    for port_info in discovered_ports:
        db.session.add(
            PortResult(
                assessment_id=assessment.id,
                port_number=port_info["port_number"],
                protocol=port_info["protocol"],
                state=port_info["state"],
                service=port_info["service"],
                product=port_info["product"],
                version=port_info["version"],
                extra_info=port_info["extra_info"],
            )
        )

    open_count = sum(1 for item in discovered_ports if item["state"] == "open")
    assessment.status = "Completed"
    assessment.completed_at = datetime.now(timezone.utc)
    assessment.error_message = None
    db.session.add(
        Activity(
            user_id=user.id,
            action="Assessment Completed",
            description=(
                f"Completed assessment #{assessment.id} on '{asset.name}' "
                f"({validated_target}): {open_count} open port(s) discovered."
            ),
        )
    )
    db.session.commit()

    nvd_warnings = []
    completed = get_assessment(assessment.id)
    analyze_assessment_vulnerabilities(
        completed,
        user=user,
        nvd_enabled=nvd_enabled,
        nvd_api_url=nvd_api_url,
        nvd_timeout=nvd_timeout,
        nvd_api_key=nvd_api_key,
        http_opener=http_opener,
        warnings_out=nvd_warnings,
    )
    final_assessment = get_assessment(assessment.id)
    final_assessment._nvd_warnings = nvd_warnings
    return final_assessment
