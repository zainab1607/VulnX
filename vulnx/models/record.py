from datetime import datetime, timezone

from ..extensions import db


class Record(db.Model):
    __tablename__ = "records"
    __table_args__ = (
        db.CheckConstraint("severity IN ('Critical', 'High', 'Medium', 'Low')", name="ck_records_severity"),
        db.CheckConstraint("status IN ('Open', 'In Progress', 'Resolved')", name="ck_records_status"),
    )

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    category = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.String(10), nullable=False)
    status = db.Column(db.String(20), nullable=False, default="Open")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False,
                           default=lambda: datetime.now(timezone.utc))
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)

    user = db.relationship("User", back_populates="records")
