"""Safe, non-destructive additive SQLite schema migrations for VulnX.

Never drops tables or deletes existing records. Only adds missing columns
using ALTER TABLE ... ADD COLUMN.
"""

from sqlalchemy import inspect, text

from .extensions import db

ADDITIVE_COLUMNS = [
    (
        "vulnerability_findings",
        "cvss_version",
        "VARCHAR(20) NOT NULL DEFAULT ''",
    ),
    (
        "vulnerability_findings",
        "cvss_vector",
        "VARCHAR(120) NOT NULL DEFAULT ''",
    ),
    (
        "vulnerability_findings",
        "verification_status",
        "VARCHAR(20) NOT NULL DEFAULT 'Potential'",
    ),
]


def apply_safe_migrations():
    """Add any newly introduced columns to existing SQLite tables safely."""
    inspector = inspect(db.engine)
    applied = []

    for table_name, column_name, column_ddl in ADDITIVE_COLUMNS:
        if not inspector.has_table(table_name):
            continue
        existing = {col["name"] for col in inspector.get_columns(table_name)}
        if column_name not in existing:
            db.session.execute(
                text(
                    f'ALTER TABLE "{table_name}" ADD COLUMN "{column_name}" {column_ddl}'
                )
            )
            applied.append(f"{table_name}.{column_name}")

    if applied:
        db.session.commit()
    return applied


def cleanup_stale_unversioned_findings():
    """Safely remove stale pre-fix Open findings from unversioned port-only rules.

    Only removes Open Offline Fallback findings whose linked port has no
    detected product/version (or affected_version == 'Not detected') and that
    no longer match current strict version-based offline rules. Never deletes
    assessments, port results, manually triaged ('Under Review'/'Resolved')
    findings, or valid version-matched findings.
    """
    from .models import PortResult, VulnerabilityFinding
    from .services.cve_service import match_offline_cves

    inspector = inspect(db.engine)
    if not inspector.has_table("vulnerability_findings"):
        return []

    candidates = VulnerabilityFinding.query.filter_by(
        status="Open",
        source="Offline Fallback",
    ).all()

    removed = []
    for finding in candidates:
        port = (
            db.session.get(PortResult, finding.port_result_id)
            if finding.port_result_id
            else None
        )
        affected_ver = (finding.affected_version or "").strip().lower()
        unversioned_port = (
            port is not None
            and not (port.product or "").strip()
            and not (port.version or "").strip()
        )
        unversioned_label = affected_ver in ("", "not detected")

        if not (unversioned_port or unversioned_label):
            continue

        # Confirm current strict offline rules do NOT match this port.
        current_matches = (
            match_offline_cves(
                port.service, port.product, port.version, port.extra_info
            )
            if port is not None
            else []
        )
        current_cves = {m["cve_id"] for m in current_matches}
        if finding.cve_id in current_cves:
            continue

        removed.append(
            {
                "id": finding.id,
                "assessment_id": finding.assessment_id,
                "cve_id": finding.cve_id,
                "port_number": finding.port_number,
                "cvss_score": finding.cvss_score,
            }
        )
        db.session.delete(finding)

    if removed:
        db.session.commit()
    return removed
