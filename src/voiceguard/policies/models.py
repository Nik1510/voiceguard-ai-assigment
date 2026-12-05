import hashlib
import json
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from voiceguard.domain.enums import (
    AuditStatus,
    FindingSeverity,
    FindingStatus,
    Severity,
    Speaker,
    VerificationMethod,
)


class MatchType(StrEnum):
    """Supported deterministic rule matching strategies."""

    PHRASE_ANY = "PHRASE_ANY"
    REGEX_ANY = "REGEX_ANY"
    MISSING_REQUIRED_PHRASE = "MISSING_REQUIRED_PHRASE"
    CLAIM_WITHOUT_CONFIRMATION = "CLAIM_WITHOUT_CONFIRMATION"


class RuleMatchConfig(BaseModel):
    """Configuration for deterministic rule matching."""

    model_config = ConfigDict(frozen=True)

    match_type: MatchType
    speaker: Speaker = Speaker.AGENT
    patterns: tuple[str, ...] = Field(min_length=1)
    negation_prefixes: tuple[str, ...] = ()
    confirmation_patterns: tuple[str, ...] = ()
    action_confirmations: dict[str, tuple[str, ...]] = Field(default_factory=dict)
    case_sensitive: bool = False
    redact_matched_text: bool = False


class PolicyRule(BaseModel):
    """Immutable definition of a single deterministic safety rule."""

    model_config = ConfigDict(frozen=True)

    rule_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str = Field(min_length=1)
    severity: FindingSeverity
    enabled: bool = True
    proposed_finding_status: FindingStatus = FindingStatus.ACTIVE
    match_config: RuleMatchConfig


class PolicyDefinition(BaseModel):
    """Immutable, versioned safety policy definition."""

    model_config = ConfigDict(frozen=True)

    policy_id: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str = Field(min_length=1)
    rules: tuple[PolicyRule, ...] = Field(min_length=1)

    def compute_hash(self) -> str:
        """Compute a stable SHA-256 hash of the canonical policy definition."""
        canonical = self.model_dump(mode="json")
        serialized = json.dumps(
            canonical,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


class FindingEvidence(BaseModel):
    """Traceable evidence linking a finding to a specific normalized turn."""

    model_config = ConfigDict(frozen=True)

    turn_index: int = Field(ge=0)
    speaker: Speaker
    matched_rule: str
    evidence_snippet: str = Field(min_length=1)
    match_type: MatchType
    explanation: str = Field(min_length=1)


class EvaluatedFinding(BaseModel):
    """In-memory deterministic finding produced by the policy engine."""

    model_config = ConfigDict(frozen=True)

    policy_id: str
    rule_id: str
    severity: FindingSeverity
    verification_method: VerificationMethod = VerificationMethod.DETERMINISTIC
    finding_status: FindingStatus
    evidence: FindingEvidence


class PolicyEvaluationResult(BaseModel):
    """Structured result of evaluating a normalized call against a policy."""

    model_config = ConfigDict(frozen=True)

    policy_id: str
    policy_version: str
    policy_hash: str
    findings: tuple[EvaluatedFinding, ...]
    overall_severity: Severity
    proposed_status: AuditStatus
    evaluation_duration_ms: float
