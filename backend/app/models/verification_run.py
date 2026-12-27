from datetime import datetime, timezone

from sqlalchemy import (
    Column, DateTime, ForeignKey, Integer, JSON, String, Text,
    Index,
)
from backend.app.models.base import Base


class VerificationRun(Base):
    __tablename__ = "verification_runs"

    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False, index=True)
    contract_version_id = Column(
        Integer, ForeignKey("contract_versions.id"), nullable=True
    )
    status = Column(String(20), nullable=False, default="UNVERIFIED")
    total = Column(Integer, nullable=False, default=0)
    passed = Column(Integer, nullable=False, default=0)
    failed = Column(Integer, nullable=False, default=0)
    unverified = Column(Integer, nullable=False, default=0)
    summary = Column(JSON, nullable=False, default=dict)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        Index("ix_verification_project_created", "project_id", "created_at"),
    )


class VerificationResult(Base):
    __tablename__ = "verification_results"

    id = Column(Integer, primary_key=True)
    run_id = Column(
        Integer, ForeignKey("verification_runs.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    policy_uid = Column(String(36), nullable=True)
    policy_name = Column(String(255), nullable=False)
    policy_type = Column(String(64), nullable=False)
    status = Column(String(20), nullable=False)
    reason = Column(Text, nullable=False)
    evidence = Column(JSON, nullable=False, default=dict)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
