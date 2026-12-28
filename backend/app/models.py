"""Application and assessment ORM models."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SystemCheck(Base):
    """Small database proof table retained from the foundation milestone."""

    __tablename__ = "system_checks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)


class TargetApplication(Base):
    __tablename__ = "target_applications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    base_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    assessments: Mapped[list[Assessment]] = relationship(
        back_populates="target_application",
        cascade="all, delete-orphan",
        order_by="Assessment.id",
    )


class Assessment(Base):
    __tablename__ = "assessments"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'running', 'completed', 'failed')",
            name="ck_assessments_status",
        ),
        CheckConstraint(
            "execution_mode IN ('simulated', 'local_lab')",
            name="ck_assessments_execution_mode",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    target_application_id: Mapped[int] = mapped_column(
        ForeignKey("target_applications.id"), nullable=False
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="pending", server_default=text("'pending'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    outcome: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Chosen by the server when the assessment is created, and never changed.
    execution_mode: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="simulated",
        server_default=text("'simulated'"),
    )
    lab_profile: Mapped[str | None] = mapped_column(String(64), nullable=True)
    target_version: Mapped[str | None] = mapped_column(String(32), nullable=True)

    target_application: Mapped[TargetApplication] = relationship(
        back_populates="assessments"
    )
    findings: Mapped[list[VulnerabilityFindingRecord]] = relationship(
        back_populates="assessment",
        cascade="all, delete-orphan",
        order_by="VulnerabilityFindingRecord.id",
    )


class VulnerabilityFindingRecord(Base):
    __tablename__ = "vulnerability_findings"
    __table_args__ = (
        UniqueConstraint(
            "assessment_id",
            "finding_id",
            "target_path",
            name="uq_vulnerability_findings_assessment_finding_path",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    assessment_id: Mapped[int] = mapped_column(
        ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    target_path: Mapped[str] = mapped_column(String(2048), nullable=False)
    affected_component: Mapped[str] = mapped_column(String(2048), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    remediation_reference: Mapped[str] = mapped_column(String(128), nullable=False)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    assessment: Mapped[Assessment] = relationship(back_populates="findings")

    @property
    def execution_mode(self) -> str:
        return self.assessment.execution_mode
