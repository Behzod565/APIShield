from datetime import datetime, timezone

from sqlalchemy import (
    Column, DateTime, ForeignKey, Integer, JSON, String, Text,
    UniqueConstraint, Index,
)

from backend.app.models.base import Base


class ContractVersion(Base):
    __tablename__ = "contract_versions"

    id = Column(Integer, primary_key=True, index=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False, index=True)
    version = Column(Integer, nullable=False)
    title = Column(String(255), nullable=True)
    openapi_version = Column(String(32), nullable=False)
    content_hash = Column(String(64), nullable=False)
    raw_content = Column(Text, nullable=False)
    parsed_contract = Column(JSON, nullable=False)
    security_analysis = Column(JSON, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        UniqueConstraint("project_id", "version", name="uq_contract_project_version"),
        UniqueConstraint("project_id", "content_hash", name="uq_contract_project_hash"),
        Index("ix_contract_project_created", "project_id", "created_at"),
    )
