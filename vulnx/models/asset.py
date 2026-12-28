from datetime import datetime, timezone

from ..extensions import db


class Asset(db.Model):
    __tablename__ = "assets"
    __table_args__ = (
        db.CheckConstraint(
            "asset_type IN ('Server', 'Workstation', 'Router', 'Database', 'Other')",
            name="ck_assets_type",
        ),
        db.CheckConstraint(
            "environment IN ('Production', 'Development', 'Testing', 'Lab')",
            name="ck_assets_environment",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    target = db.Column(db.String(255), nullable=False, index=True)
    asset_type = db.Column(db.String(20), nullable=False)
    environment = db.Column(db.String(20), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    is_authorized = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    owner_id = db.Column(
        db.Integer, db.ForeignKey("users.id"), nullable=False, index=True
    )

    owner = db.relationship("User", back_populates="assets")
    assessments = db.relationship(
        "Assessment",
        back_populates="asset",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    findings = db.relationship(
        "VulnerabilityFinding",
        back_populates="asset",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    @property
    def is_eligible_for_assessment(self):
        """Only explicitly authorized assets may be scanned in future stages."""
        return bool(self.is_authorized)
