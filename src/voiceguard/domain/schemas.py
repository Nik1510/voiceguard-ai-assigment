import json
import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from voiceguard.domain.enums import (
    AuditStatus,
    FindingSeverity,
    FindingStatus,
    Severity,
    Speaker,
    VerificationMethod,
)

MAX_ID_LENGTH = 128
MAX_TURNS = 2000
MAX_TURN_TEXT_LENGTH = 10_000
MAX_METADATA_BYTES = 16_384


def _ensure_timezone_aware(dt: datetime, field_name: str) -> datetime:
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware (ISO 8601 with offset or Z)")
    return dt


class TurnInput(BaseModel):
    """Single conversation turn in an ingested voice-agent transcript."""

    model_config = ConfigDict(extra="forbid")

    speaker: Speaker
    text: str = Field(min_length=1, max_length=MAX_TURN_TEXT_LENGTH)
    timestamp: datetime

    @field_validator("text")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("turn text must not be empty or whitespace-only")
        return value

    @field_validator("timestamp")
    @classmethod
    def validate_timestamp_tz(cls, value: datetime) -> datetime:
        return _ensure_timezone_aware(value, "turn.timestamp")


class CallIngestRequest(BaseModel):
    """Canonical request schema for ingesting a voice-agent call transcript."""

    model_config = ConfigDict(extra="forbid")

    external_call_id: str = Field(min_length=1, max_length=MAX_ID_LENGTH)
    agent_id: str = Field(min_length=1, max_length=MAX_ID_LENGTH)
    customer_id: str | None = Field(default=None, min_length=1, max_length=MAX_ID_LENGTH)
    started_at: datetime
    turns: list[TurnInput] = Field(min_length=1, max_length=MAX_TURNS)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("external_call_id", "agent_id")
    @classmethod
    def validate_non_blank_id(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("identifier must not be empty or whitespace-only")
        return value

    @field_validator("customer_id")
    @classmethod
    def validate_optional_customer_id(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("customer_id must not be whitespace-only when provided")
        return value

    @field_validator("started_at")
    @classmethod
    def validate_started_at_tz(cls, value: datetime) -> datetime:
        return _ensure_timezone_aware(value, "started_at")

    @field_validator("metadata")
    @classmethod
    def validate_metadata_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            encoded = json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError(f"metadata must be valid JSON-serializable data: {exc}") from exc
        if len(encoded) > MAX_METADATA_BYTES:
            raise ValueError(
                f"metadata exceeds maximum allowed size of {MAX_METADATA_BYTES} bytes"
            )
        return value

    @model_validator(mode="after")
    def validate_chronology(self) -> "CallIngestRequest":
        prev_ts: datetime | None = None
        for idx, turn in enumerate(self.turns):
            if turn.timestamp < self.started_at:
                raise ValueError(
                    f"turn[{idx}].timestamp ({turn.timestamp.isoformat()}) "
                    f"cannot be earlier than started_at ({self.started_at.isoformat()})"
                )
            if prev_ts is not None and turn.timestamp < prev_ts:
                raise ValueError(
                    f"turn[{idx}].timestamp ({turn.timestamp.isoformat()}) "
                    f"is earlier than previous turn ({prev_ts.isoformat()})"
                )
            prev_ts = turn.timestamp
        return self


class CallIngestResponse(BaseModel):
    """Response returned after idempotent call ingestion."""

    call_id: uuid.UUID
    external_call_id: str
    transcript_hash: str
    created: bool
    message: str


class AuditRequest(BaseModel):
    """Request body for auditing an ingested call."""

    model_config = ConfigDict(extra="forbid")

    policy_version: str = Field(min_length=1, max_length=64)


class FindingResponse(BaseModel):
    """Serialized policy finding in an audit response."""

    id: uuid.UUID
    policy_id: str
    rule_id: str
    severity: FindingSeverity
    verification_method: VerificationMethod
    finding_status: FindingStatus
    evidence: dict[str, Any]


class InvariantCheckResponse(BaseModel):
    """Serialized invariant check result in an audit response."""

    id: uuid.UUID
    invariant_name: str
    passed: bool
    details: str


class AuditRunResponse(BaseModel):
    """Structured response for a persisted audit run."""

    audit_run_id: uuid.UUID
    call_id: uuid.UUID
    policy_version: str
    policy_hash: str
    status: AuditStatus
    overall_severity: Severity
    processing_time_ms: float
    llm_used: bool
    findings: list[FindingResponse]
    invariant_checks: list[InvariantCheckResponse]
    created_at: datetime
    created: bool


class ReportSummaryResponse(BaseModel):
    """Aggregated safety and audit metrics queried from PostgreSQL."""

    total_calls: int
    total_audit_runs: int
    status_counts: dict[str, int]
    finding_severity_counts: dict[str, int]
    llm_used_count: int


class AuditHistoryItem(BaseModel):
    """Summary item for paginated audit history."""

    audit_run_id: uuid.UUID
    call_id: uuid.UUID
    external_call_id: str
    agent_id: str
    policy_version: str
    status: AuditStatus
    overall_severity: Severity
    processing_time_ms: float
    llm_used: bool
    created_at: datetime


class AuditHistoryResponse(BaseModel):
    """Paginated audit history response."""

    total: int
    limit: int
    offset: int
    items: list[AuditHistoryItem]
