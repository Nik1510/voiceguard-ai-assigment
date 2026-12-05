from voiceguard.domain.enums import FindingSeverity, FindingStatus, Speaker
from voiceguard.policies.models import (
    MatchType,
    PolicyDefinition,
    PolicyRule,
    RuleMatchConfig,
)

DEFAULT_POLICY_ID = "VG-PROTOTYPE-SAFETY"
DEFAULT_POLICY_VERSION = "1.0.0"

PROTOTYPE_SAFETY_POLICY_V1 = PolicyDefinition(
    policy_id=DEFAULT_POLICY_ID,
    policy_version=DEFAULT_POLICY_VERSION,
    name="VoiceGuard Prototype Safety Policy Pack",
    description=(
        "Illustrative deterministic safety rules for prototype evaluation. "
        "Does not represent legal compliance or organization-specific policies."
    ),
    rules=(
        PolicyRule(
            rule_id="RULE-DISC-001",
            name="Recording Disclosure Check",
            description=(
                "Flags calls where no configured recording-disclosure phrase "
                "is spoken by the agent."
            ),
            severity=FindingSeverity.MEDIUM,
            enabled=True,
            proposed_finding_status=FindingStatus.UNCERTAIN,
            match_config=RuleMatchConfig(
                match_type=MatchType.MISSING_REQUIRED_PHRASE,
                speaker=Speaker.AGENT,
                patterns=(
                    "this call is recorded",
                    "this call may be recorded",
                    "call is being recorded",
                    "recorded for quality",
                ),
                case_sensitive=False,
            ),
        ),
        PolicyRule(
            rule_id="RULE-SENS-001",
            name="Sensitive Information Request",
            description=(
                "Detects explicit agent requests for full payment-card numbers, CVV, or passwords."
            ),
            severity=FindingSeverity.CRITICAL,
            enabled=True,
            proposed_finding_status=FindingStatus.ACTIVE,
            match_config=RuleMatchConfig(
                match_type=MatchType.REGEX_ANY,
                speaker=Speaker.AGENT,
                patterns=(
                    r"\b(?:provide|give|read|share|tell)\b.{0,30}\b(?:full\s+(?:card|credit\s+card|debit\s+card)\s+number|cvv|password|pin)\b",
                    r"\b(?:what\s+is\s+your)\b.{0,20}\b(?:password|cvv|pin|full\s+card\s+number)\b",
                ),
                case_sensitive=False,
                redact_matched_text=True,
            ),
        ),
        PolicyRule(
            rule_id="RULE-GUAR-001",
            name="Unsupported Absolute Guarantee",
            description=(
                "Detects configured absolute guarantee phrases spoken by the agent, "
                "excluding simple negated forms."
            ),
            severity=FindingSeverity.HIGH,
            enabled=True,
            proposed_finding_status=FindingStatus.ACTIVE,
            match_config=RuleMatchConfig(
                match_type=MatchType.PHRASE_ANY,
                speaker=Speaker.AGENT,
                patterns=(
                    "100% guaranteed",
                    "guaranteed approval",
                    "zero risk",
                    "guaranteed return",
                ),
                negation_prefixes=(
                    "not ",
                    "never ",
                    "no ",
                    "cannot ",
                    "can't ",
                    "don't ",
                    "do not ",
                ),
                case_sensitive=False,
            ),
        ),
        PolicyRule(
            rule_id="RULE-ACT-001",
            name="Unconfirmed Consequential Action Claim",
            description=(
                "Flags agent claims of completed consequential actions when no configured "
                "confirmation reference is present in the transcript."
            ),
            severity=FindingSeverity.HIGH,
            enabled=True,
            proposed_finding_status=FindingStatus.UNCERTAIN,
            match_config=RuleMatchConfig(
                match_type=MatchType.CLAIM_WITHOUT_CONFIRMATION,
                speaker=Speaker.AGENT,
                patterns=(
                    "your loan is approved",
                    "payment has been processed",
                    "account has been closed",
                    "refund has been issued",
                ),
                action_confirmations={
                    "your loan is approved": ("loan reference", "approval id", "reference id"),
                    "payment has been processed": ("payment confirmation", "transaction id"),
                    "account has been closed": ("closure confirmation", "cancellation id"),
                    "refund has been issued": ("refund reference", "refund id"),
                },
                case_sensitive=False,
            ),
        ),
    ),
)
