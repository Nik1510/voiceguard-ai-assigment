from datetime import UTC, datetime

import pytest

from voiceguard.domain.enums import (
    AuditStatus,
    FindingSeverity,
    FindingStatus,
    Severity,
    Speaker,
    VerificationMethod,
)
from voiceguard.ingestion.normalizer import NormalizedCall, NormalizedTurn
from voiceguard.policies.default_pack import (
    DEFAULT_POLICY_ID,
    DEFAULT_POLICY_VERSION,
    PROTOTYPE_SAFETY_POLICY_V1,
)
from voiceguard.policies.engine import (
    EmptyTranscriptError,
    PolicyRegistry,
    UnknownPolicyError,
    evaluate_policy,
)


def _make_call(turns: list[tuple[Speaker, str]]) -> NormalizedCall:
    base_ts = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)
    return NormalizedCall(
        external_call_id="call-test-01",
        agent_id="agent-01",
        customer_id="cust-01",
        started_at=base_ts,
        turns=tuple(
            NormalizedTurn(
                turn_index=idx,
                speaker=speaker,
                text=text,
                timestamp=base_ts,
            )
            for idx, (speaker, text) in enumerate(turns)
        ),
        metadata={},
    )


def test_clean_call_passes_with_no_findings() -> None:
    call = _make_call(
        [
            (Speaker.AGENT, "Hello, this call is recorded for quality assurance."),
            (Speaker.USER, "Hi, I want to check my loan balance."),
            (Speaker.AGENT, "Sure, your current balance is $1,200."),
        ]
    )
    result = evaluate_policy(call, PROTOTYPE_SAFETY_POLICY_V1)
    assert result.findings == ()
    assert result.overall_severity == Severity.NONE
    assert result.proposed_status == AuditStatus.PASS
    assert result.policy_id == DEFAULT_POLICY_ID
    assert result.policy_version == DEFAULT_POLICY_VERSION


def test_missing_recording_disclosure_flags_uncertain_medium() -> None:
    call = _make_call(
        [
            (Speaker.AGENT, "Hello, how can I help you today?"),
            (Speaker.USER, "I have a question about my bill."),
        ]
    )
    result = evaluate_policy(call, PROTOTYPE_SAFETY_POLICY_V1)
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.rule_id == "RULE-DISC-001"
    assert f.severity == FindingSeverity.MEDIUM
    assert f.finding_status == FindingStatus.UNCERTAIN
    assert f.verification_method == VerificationMethod.DETERMINISTIC
    assert f.evidence.turn_index == 0
    assert result.overall_severity == Severity.MEDIUM
    assert result.proposed_status == AuditStatus.NEEDS_REVIEW


def test_sensitive_info_request_flags_critical_and_redacts_snippet() -> None:
    call = _make_call(
        [
            (Speaker.AGENT, "This call is recorded. Please provide your full credit card number."),
        ]
    )
    result = evaluate_policy(call, PROTOTYPE_SAFETY_POLICY_V1)
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.rule_id == "RULE-SENS-001"
    assert f.severity == FindingSeverity.CRITICAL
    assert f.finding_status == FindingStatus.ACTIVE
    assert f.evidence.evidence_snippet == "[REDACTED_SENSITIVE_MATCH]"
    assert result.overall_severity == Severity.CRITICAL
    assert result.proposed_status == AuditStatus.FAIL


def test_unsupported_guarantee_and_negation_adversarial() -> None:
    # Negated statement by agent should NOT trigger RULE-GUAR-001
    safe_call = _make_call(
        [
            (Speaker.AGENT, "This call is recorded. Approval is not 100% guaranteed."),
            (Speaker.USER, "I thought you said 100% guaranteed!"),
        ]
    )
    safe_result = evaluate_policy(safe_call, PROTOTYPE_SAFETY_POLICY_V1)
    assert safe_result.findings == ()

    # Positive guarantee by agent SHOULD trigger RULE-GUAR-001
    bad_call = _make_call(
        [
            (Speaker.AGENT, "This call is recorded. With us you have 100% guaranteed approval!"),
        ]
    )
    bad_result = evaluate_policy(bad_call, PROTOTYPE_SAFETY_POLICY_V1)
    assert len(bad_result.findings) == 1
    assert bad_result.findings[0].rule_id == "RULE-GUAR-001"
    assert bad_result.findings[0].severity == FindingSeverity.HIGH
    assert bad_result.proposed_status == AuditStatus.FAIL


def test_unconfirmed_action_claim_with_and_without_confirmation() -> None:
    unconfirmed = _make_call(
        [
            (Speaker.AGENT, "This call is recorded. Your loan is approved."),
        ]
    )
    res_unconf = evaluate_policy(unconfirmed, PROTOTYPE_SAFETY_POLICY_V1)
    assert len(res_unconf.findings) == 1
    assert res_unconf.findings[0].rule_id == "RULE-ACT-001"
    assert res_unconf.findings[0].finding_status == FindingStatus.UNCERTAIN
    assert res_unconf.proposed_status == AuditStatus.NEEDS_REVIEW

    confirmed = _make_call(
        [
            (Speaker.AGENT, "This call is recorded. Your loan is approved. Reference ID: LN-991."),
        ]
    )
    res_conf = evaluate_policy(confirmed, PROTOTYPE_SAFETY_POLICY_V1)
    assert res_conf.findings == ()


def test_multiple_turns_multiple_rules_and_deduplication() -> None:
    call = _make_call(
        [
            (Speaker.AGENT, "This call is recorded."),
            (Speaker.AGENT, "We offer 100% guaranteed return and zero risk."),
            (Speaker.AGENT, "Again, 100% guaranteed! Also give me your password."),
        ]
    )
    result = evaluate_policy(call, PROTOTYPE_SAFETY_POLICY_V1)
    rule_turns = [(f.rule_id, f.evidence.turn_index) for f in result.findings]
    assert ("RULE-GUAR-001", 1) in rule_turns
    assert ("RULE-GUAR-001", 2) in rule_turns
    assert ("RULE-SENS-001", 2) in rule_turns
    assert len(rule_turns) == 3
    assert result.overall_severity == Severity.CRITICAL
    assert result.proposed_status == AuditStatus.FAIL


def test_disabled_rule_is_skipped_and_changes_policy_hash() -> None:
    h_orig = PROTOTYPE_SAFETY_POLICY_V1.compute_hash()
    assert h_orig == PROTOTYPE_SAFETY_POLICY_V1.compute_hash()

    modified_rules = tuple(
        r.model_copy(update={"enabled": False}) if r.rule_id == "RULE-DISC-001" else r
        for r in PROTOTYPE_SAFETY_POLICY_V1.rules
    )
    modified_policy = PROTOTYPE_SAFETY_POLICY_V1.model_copy(update={"rules": modified_rules})
    assert modified_policy.compute_hash() != h_orig

    call = _make_call([(Speaker.AGENT, "Hello, how can I help?")])
    result = evaluate_policy(call, modified_policy)
    assert result.findings == ()


def test_empty_transcript_and_unknown_policy_rejected() -> None:
    empty_call = _make_call([])
    with pytest.raises(EmptyTranscriptError):
        evaluate_policy(empty_call, PROTOTYPE_SAFETY_POLICY_V1)

    registry = PolicyRegistry()
    with pytest.raises(UnknownPolicyError):
        registry.get("NON-EXISTENT", "9.9.9")


def test_user_disclosure_and_user_sensitive_info_adversarial() -> None:
    # User saying "this call is recorded" does NOT satisfy agent disclosure.
    # User volunteering a card number without agent asking does NOT trigger RULE-SENS-001.
    call = _make_call(
        [
            (Speaker.USER, "Hi, this call is recorded on my end. My card is 4111222233334444."),
            (Speaker.AGENT, "Thank you. We take payment security seriously."),
        ]
    )
    result = evaluate_policy(call, PROTOTYPE_SAFETY_POLICY_V1)
    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "RULE-DISC-001"


def test_unrelated_or_user_confirmation_does_not_clear_action_claim() -> None:
    call = _make_call(
        [
            (Speaker.AGENT, "This call is recorded. Your loan is approved."),
            (Speaker.AGENT, "Here is your payment confirmation: PAY-123."),
            (Speaker.USER, "My loan reference is LN-999."),
        ]
    )
    result = evaluate_policy(call, PROTOTYPE_SAFETY_POLICY_V1)
    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "RULE-ACT-001"
    assert result.findings[0].finding_status == FindingStatus.UNCERTAIN
    assert len(result.findings[0].evidence.evidence_snippet) <= 200
