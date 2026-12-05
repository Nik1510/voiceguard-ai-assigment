from enum import StrEnum


class Speaker(StrEnum):
    """Canonical speaker role in a voice-agent conversation."""

    AGENT = "AGENT"
    USER = "USER"
    SYSTEM = "SYSTEM"


class AuditStatus(StrEnum):
    """Overall outcome of an audit run."""

    PASS = "PASS"
    FAIL = "FAIL"
    NEEDS_REVIEW = "NEEDS_REVIEW"


class Severity(StrEnum):
    """Overall severity level for an audit run."""

    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class FindingSeverity(StrEnum):
    """Severity level for an individual policy finding."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class VerificationMethod(StrEnum):
    """How a finding was produced or verified."""

    DETERMINISTIC = "DETERMINISTIC"
    HYBRID_LLM = "HYBRID_LLM"


class FindingStatus(StrEnum):
    """Lifecycle status of an individual finding."""

    ACTIVE = "ACTIVE"
    CONFIRMED = "CONFIRMED"
    DISMISSED = "DISMISSED"
    UNCERTAIN = "UNCERTAIN"
