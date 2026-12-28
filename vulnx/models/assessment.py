from datetime import datetime, timezone

from ..extensions import db


class Assessment(db.Model):
    __tablename__ = "assessments"
    __table_args__ = (
        db.CheckConstraint(
            "status IN ('Pending', 'Running', 'Completed', 'Failed')",
            name="ck_assessments_status",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    asset_id = db.Column(
        db.Integer,
        db.ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    owner_id = db.Column(
        db.Integer, db.ForeignKey("users.id"), nullable=False, index=True
    )
    target = db.Column(db.String(255), nullable=False)
    scan_profile = db.Column(db.String(30), nullable=False, default="quick")
    status = db.Column(db.String(20), nullable=False, default="Pending")
    started_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    error_message = db.Column(db.Text, nullable=True)

    asset = db.relationship("Asset", back_populates="assessments")
    owner = db.relationship("User", back_populates="assessments")
    port_results = db.relationship(
        "PortResult",
        back_populates="assessment",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="PortResult.port_number",
    )
    findings = db.relationship(
        "VulnerabilityFinding",
        back_populates="assessment",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="VulnerabilityFinding.id",
    )
