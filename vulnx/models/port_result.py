from ..extensions import db


class PortResult(db.Model):
    __tablename__ = "port_results"

    id = db.Column(db.Integer, primary_key=True)
    assessment_id = db.Column(
        db.Integer,
        db.ForeignKey("assessments.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    port_number = db.Column(db.Integer, nullable=False)
    protocol = db.Column(db.String(10), nullable=False, default="tcp")
    state = db.Column(db.String(20), nullable=False)
    service = db.Column(db.String(100), nullable=False, default="unknown")
    product = db.Column(db.String(120), nullable=False, default="")
    version = db.Column(db.String(120), nullable=False, default="")
    extra_info = db.Column(db.String(255), nullable=False, default="")

    assessment = db.relationship("Assessment", back_populates="port_results")
    findings = db.relationship("VulnerabilityFinding", back_populates="port_result")

    @property
    def full_version(self):
        parts = [part for part in (self.product, self.version) if part]
        base = " ".join(parts)
        if self.extra_info:
            return f"{base} ({self.extra_info})" if base else self.extra_info
        return base or "Not detected"
