from dataclasses import dataclass

from voiceguard.domain.enums import (
    AuditStatus,
    FindingSeverity,
    FindingStatus,
    Severity,
    VerificationMethod,
)
from voiceguard.storage.models import AuditRun, CallRecord, Finding

_SEVERITY_RANK: dict[str, int] = {
    Severity.NONE.value: 0,
    Severity.LOW.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.HIGH.value: 3,
    Severity.CRITICAL.value: 4,
}

MAX_EVIDENCE_SNIPPET_LENGTH = 200


class CriticalFindingImmutabilityError(Exception):
    """Raised when attempting to dismiss or downgrade a critical deterministic finding."""


def guard_finding_status_transition(
    finding: Finding,
    new_status: FindingStatus,
) -> None:
    """Enforce that critical deterministic findings cannot be dismissed."""
    if (
        finding.verification_method == VerificationMethod.DETERMINISTIC
        and finding.severity == FindingSeverity.CRITICAL
        and new_status == FindingStatus.DISMISSED
    ):
        raise CriticalFindingImmutabilityError(
            f"Critical deterministic finding '{finding.rule_id}' cannot be dismissed."
        )


@dataclass(frozen=True, slots=True)
class InvariantOutcome:
    """Result of a single system invariant check."""

    invariant_name: str
    passed: bool
    details: str


def verify_audit_invariants(
    call: CallRecord,
    audit_run: AuditRun,
    findings: list[Finding],
) -> tuple[bool, list[InvariantOutcome]]:
    """Verify non-negotiable system invariants against persisted audit data."""
    outcomes: list[InvariantOutcome] = []

    # Invariant A: Critical deterministic findings cannot be dismissed
    dismissed_critical = [
        f.rule_id
        for f in findings
        if f.verification_method == VerificationMethod.DETERMINISTIC
        and f.severity == FindingSeverity.CRITICAL
        and f.finding_status == FindingStatus.DISMISSED
    ]
    outcomes.append(
        InvariantOutcome(
            invariant_name="critical_deterministic_immutability",
            passed=len(dismissed_critical) == 0,
            details=(
                "No critical deterministic findings dismissed."
                if not dismissed_critical
                else f"Critical deterministic findings dismissed: {dismissed_critical}"
            ),
        )
    )

    # Invariant B: Evidence validity
    num_turns = len(call.normalized_turns)
    invalid_evidence: list[str] = []
    for f in findings:
        ev = f.evidence or {}
        turn_idx = ev.get("turn_index")
        snippet = ev.get("evidence_snippet")
        if not isinstance(turn_idx, int) or turn_idx < 0 or turn_idx >= num_turns:
            invalid_evidence.append(f"{f.rule_id}:invalid_turn_index({turn_idx})")
        elif not isinstance(snippet, str) or not snippet.strip():
            invalid_evidence.append(f"{f.rule_id}:empty_snippet")
        elif len(snippet) > MAX_EVIDENCE_SNIPPET_LENGTH:
            invalid_evidence.append(f"{f.rule_id}:oversized_snippet({len(snippet)})")
    outcomes.append(
        InvariantOutcome(
            invariant_name="evidence_validity",
            passed=len(invalid_evidence) == 0,
            details=(
                "All findings contain valid, bounded evidence."
                if not invalid_evidence
                else f"Invalid evidence: {invalid_evidence}"
            ),
        )
    )

    # Invariant C: Audit uniqueness metadata present (enforced at DB via uq_audit_runs_call_policy)
    uniqueness_ok = bool(audit_run.call_id and audit_run.policy_version)
    outcomes.append(
        InvariantOutcome(
            invariant_name="audit_uniqueness",
            passed=uniqueness_ok,
            details="Audit run scoped to (call_id, policy_version).",
        )
    )

    # Invariant D: Invalid input safety
    input_safe = num_turns > 0 or audit_run.status != AuditStatus.PASS
    outcomes.append(
        InvariantOutcome(
            invariant_name="invalid_input_safety",
            passed=input_safe,
            details=(
                "Transcript has valid turns."
                if num_turns > 0
                else "Empty transcript cannot produce PASS."
            ),
        )
    )

    # Invariant E: Referential integrity
    ref_ok = audit_run.call_id == call.id and all(
        f.audit_run_id == audit_run.id for f in findings
    )
    outcomes.append(
        InvariantOutcome(
            invariant_name="referential_integrity",
            passed=ref_ok,
            details=(
                "All findings reference the persisted audit_run and call."
                if ref_ok
                else "Referential mismatch between call, audit_run, and findings."
            ),
        )
    )

    # Invariant F: Severity consistency
    active_findings = [f for f in findings if f.finding_status == FindingStatus.ACTIVE]
    max_active_rank = max(
        (_SEVERITY_RANK[f.severity.value] for f in active_findings),
        default=0,
    )
    overall_rank = _SEVERITY_RANK[audit_run.overall_severity.value]
    sev_ok = overall_rank >= max_active_rank
    outcomes.append(
        InvariantOutcome(
            invariant_name="severity_consistency",
            passed=sev_ok,
            details=(
                f"Overall severity ({audit_run.overall_severity.value}) "
                "is consistent with active findings."
                if sev_ok
                else f"Overall severity ({audit_run.overall_severity.value}) "
                "is lower than highest active finding."
            ),
        )
    )

    # Invariant G: Status consistency
    has_critical_active = any(
        f.severity == FindingSeverity.CRITICAL and f.finding_status == FindingStatus.ACTIVE
        for f in findings
    )
    has_uncertain = any(f.finding_status == FindingStatus.UNCERTAIN for f in findings)
    status_ok = not (
        (has_critical_active and audit_run.status != AuditStatus.FAIL)
        or (has_uncertain and audit_run.status == AuditStatus.PASS)
    )
    outcomes.append(
        InvariantOutcome(
            invariant_name="status_consistency",
            passed=status_ok,
            details=(
                f"Audit status ({audit_run.status.value}) is consistent with findings."
                if status_ok
                else f"Audit status ({audit_run.status.value}) violates finding-status rules."
            ),
        )
    )

    all_passed = all(o.passed for o in outcomes)
    return all_passed, outcomes
