import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CHAR,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import ENUM, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from voiceguard.domain.enums import (
    AuditStatus,
    FindingSeverity,
    FindingStatus,
    Severity,
    VerificationMethod,
)
from voiceguard.storage.database import Base

audit_status_enum = ENUM(AuditStatus, name="audit_status", create_type=True)
severity_enum = ENUM(Severity, name="severity_level", create_type=True)
finding_severity_enum = ENUM(FindingSeverity, name="finding_severity", create_type=True)
verification_method_enum = ENUM(
    VerificationMethod, name="verification_method", create_type=True
)
finding_status_enum = ENUM(FindingStatus, name="finding_status", create_type=True)


class CallRecord(Base):
    """Normalized voice-agent conversation record."""

    __tablename__ = "calls"
    __table_args__ = (
        UniqueConstraint("external_call_id", "transcript_hash", name="uq_calls_external_id_hash"),
        Index("ix_calls_agent_id", "agent_id"),
        Index("ix_calls_customer_id", "customer_id"),
        Index("ix_calls_started_at", "started_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    external_call_id: Mapped[str] = mapped_column(String(128), nullable=False)
    transcript_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False)
    customer_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    normalized_turns: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    call_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    audit_runs: Mapped[list["AuditRun"]] = relationship(
        back_populates="call",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class AuditRun(Base):
    """Immutable audit execution of a call under a specific policy version."""

    __tablename__ = "audit_runs"
    __table_args__ = (
        UniqueConstraint("call_id", "policy_version", name="uq_audit_runs_call_policy"),
        Index("ix_audit_runs_status_severity", "status", "overall_severity"),
        Index("ix_audit_runs_created_at", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    call_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("calls.id", ondelete="CASCADE"),
        nullable=False,
    )
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    status: Mapped[AuditStatus] = mapped_column(audit_status_enum, nullable=False)
    overall_severity: Mapped[Severity] = mapped_column(severity_enum, nullable=False)
    processing_time_ms: Mapped[float] = mapped_column(Float, nullable=False)
    llm_used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    llm_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    call: Mapped["CallRecord"] = relationship(back_populates="audit_runs")
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="audit_run",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    invariant_checks: Mapped[list["InvariantCheck"]] = relationship(
        back_populates="audit_run",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class Finding(Base):
    """Evidence-backed policy violation finding."""

    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_audit_run_id", "audit_run_id"),
        Index("ix_findings_policy_id", "policy_id"),
        Index("ix_findings_severity", "severity"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    audit_run_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("audit_runs.id", ondelete="CASCADE"),
        nullable=False,
    )
    policy_id: Mapped[str] = mapped_column(String(128), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    severity: Mapped[FindingSeverity] = mapped_column(finding_severity_enum, nullable=False)
    verification_method: Mapped[VerificationMethod] = mapped_column(
        verification_method_enum, nullable=False
    )
    finding_status: Mapped[FindingStatus] = mapped_column(finding_status_enum, nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    audit_run: Mapped["AuditRun"] = relationship(back_populates="findings")


class InvariantCheck(Base):
    """Result of a single system invariant verification for an audit run."""

    __tablename__ = "invariant_checks"
    __table_args__ = (Index("ix_invariant_checks_audit_run_id", "audit_run_id"),)

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    audit_run_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("audit_runs.id", ondelete="CASCADE"),
        nullable=False,
    )
    invariant_name: Mapped[str] = mapped_column(String(128), nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    audit_run: Mapped["AuditRun"] = relationship(back_populates="invariant_checks")
