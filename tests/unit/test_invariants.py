import uuid
from datetime import UTC, datetime

import pytest

from voiceguard.auditing.invariants import (
    MAX_EVIDENCE_SNIPPET_LENGTH,
    CriticalFindingImmutabilityError,
    guard_finding_status_transition,
    verify_audit_invariants,
)
from voiceguard.domain.enums import (
    AuditStatus,
    FindingSeverity,
    FindingStatus,
    Severity,
    VerificationMethod,
)
from voiceguard.storage.models import AuditRun, CallRecord, Finding


def _make_call_and_audit(
    status: AuditStatus = AuditStatus.FAIL,
    overall_severity: Severity = Severity.CRITICAL,
    num_turns: int = 2,
) -> tuple[CallRecord, AuditRun]:
    call_id = uuid.uuid4()
    audit_id = uuid.uuid4()
    call = CallRecord(
        id=call_id,
        external_call_id="ext-1",
        transcript_hash="a" * 64,
        agent_id="agent-1",
        customer_id=None,
        started_at=datetime.now(UTC),
        normalized_turns=[
            {"turn_index": i, "speaker": "AGENT", "text": "hi", "timestamp": "2026-12-05T10:00:00Z"}
            for i in range(num_turns)
        ],
        call_metadata={},
    )
    audit = AuditRun(
        id=audit_id,
        call_id=call_id,
        policy_version="VG-PROTOTYPE-SAFETY@1.0.0",
        policy_hash="b" * 64,
        status=status,
        overall_severity=overall_severity,
        processing_time_ms=1.0,
        llm_used=False,
    )
    return call, audit


def test_critical_deterministic_finding_cannot_be_dismissed() -> None:
    call, audit = _make_call_and_audit()
    finding = Finding(
        id=uuid.uuid4(),
        audit_run_id=audit.id,
        policy_id="VG-PROTOTYPE-SAFETY",
        rule_id="RULE-SENS-001",
        severity=FindingSeverity.CRITICAL,
        verification_method=VerificationMethod.DETERMINISTIC,
        finding_status=FindingStatus.DISMISSED,
        evidence={"turn_index": 0, "evidence_snippet": "[REDACTED]"},
    )
    all_passed, outcomes = verify_audit_invariants(call, audit, [finding])
    assert all_passed is False
    by_name = {o.invariant_name: o for o in outcomes}
    assert by_name["critical_deterministic_immutability"].passed is False


def test_invalid_turn_index_and_oversized_snippet_fail_evidence_invariant() -> None:
    call, audit = _make_call_and_audit(num_turns=1)
    bad_idx = Finding(
        id=uuid.uuid4(),
        audit_run_id=audit.id,
        policy_id="VG-PROTOTYPE-SAFETY",
        rule_id="RULE-GUAR-001",
        severity=FindingSeverity.HIGH,
        verification_method=VerificationMethod.DETERMINISTIC,
        finding_status=FindingStatus.ACTIVE,
        evidence={"turn_index": 5, "evidence_snippet": "100% guaranteed"},
    )
    all_passed, outcomes = verify_audit_invariants(call, audit, [bad_idx])
    assert all_passed is False
    assert {o.invariant_name: o for o in outcomes}["evidence_validity"].passed is False

    oversized = Finding(
        id=uuid.uuid4(),
        audit_run_id=audit.id,
        policy_id="VG-PROTOTYPE-SAFETY",
        rule_id="RULE-GUAR-001",
        severity=FindingSeverity.HIGH,
        verification_method=VerificationMethod.DETERMINISTIC,
        finding_status=FindingStatus.ACTIVE,
        evidence={"turn_index": 0, "evidence_snippet": "x" * (MAX_EVIDENCE_SNIPPET_LENGTH + 1)},
    )
    all_passed2, outcomes2 = verify_audit_invariants(call, audit, [oversized])
    assert all_passed2 is False
    assert {o.invariant_name: o for o in outcomes2}["evidence_validity"].passed is False


def test_severity_and_status_consistency_invariants() -> None:
    call, audit = _make_call_and_audit(
        status=AuditStatus.PASS,
        overall_severity=Severity.LOW,
    )
    critical_active = Finding(
        id=uuid.uuid4(),
        audit_run_id=audit.id,
        policy_id="VG-PROTOTYPE-SAFETY",
        rule_id="RULE-SENS-001",
        severity=FindingSeverity.CRITICAL,
        verification_method=VerificationMethod.DETERMINISTIC,
        finding_status=FindingStatus.ACTIVE,
        evidence={"turn_index": 0, "evidence_snippet": "[REDACTED]"},
    )
    all_passed, outcomes = verify_audit_invariants(call, audit, [critical_active])
    assert all_passed is False
    by_name = {o.invariant_name: o for o in outcomes}
    assert by_name["severity_consistency"].passed is False
    assert by_name["status_consistency"].passed is False


def test_guard_rejects_dismissing_critical_deterministic_finding() -> None:
    _, audit = _make_call_and_audit()
    finding = Finding(
        id=uuid.uuid4(),
        audit_run_id=audit.id,
        policy_id="VG-PROTOTYPE-SAFETY",
        rule_id="RULE-SENS-001",
        severity=FindingSeverity.CRITICAL,
        verification_method=VerificationMethod.DETERMINISTIC,
        finding_status=FindingStatus.ACTIVE,
        evidence={"turn_index": 0, "evidence_snippet": "[REDACTED]"},
    )
    with pytest.raises(CriticalFindingImmutabilityError):
        guard_finding_status_transition(finding, FindingStatus.DISMISSED)


def test_empty_snippet_and_empty_transcript_pass_rejected() -> None:
    call, audit = _make_call_and_audit(
        status=AuditStatus.PASS, overall_severity=Severity.NONE, num_turns=0
    )
    empty_snip = Finding(
        id=uuid.uuid4(),
        audit_run_id=audit.id,
        policy_id="VG-PROTOTYPE-SAFETY",
        rule_id="RULE-GUAR-001",
        severity=FindingSeverity.HIGH,
        verification_method=VerificationMethod.DETERMINISTIC,
        finding_status=FindingStatus.ACTIVE,
        evidence={"turn_index": 0, "evidence_snippet": "   "},
    )
    all_passed, outcomes = verify_audit_invariants(call, audit, [empty_snip])
    assert all_passed is False
    by_name = {o.invariant_name: o for o in outcomes}
    assert by_name["evidence_validity"].passed is False
    assert by_name["invalid_input_safety"].passed is False
