import re
import time

from voiceguard.domain.enums import (
    AuditStatus,
    FindingSeverity,
    FindingStatus,
    Severity,
    VerificationMethod,
)
from voiceguard.ingestion.normalizer import NormalizedCall, NormalizedTurn
from voiceguard.policies.default_pack import PROTOTYPE_SAFETY_POLICY_V1
from voiceguard.policies.models import (
    EvaluatedFinding,
    FindingEvidence,
    MatchType,
    PolicyDefinition,
    PolicyEvaluationResult,
    PolicyRule,
)

_SEVERITY_RANK: dict[FindingSeverity, int] = {
    FindingSeverity.LOW: 1,
    FindingSeverity.MEDIUM: 2,
    FindingSeverity.HIGH: 3,
    FindingSeverity.CRITICAL: 4,
}

_TO_OVERALL_SEVERITY: dict[FindingSeverity, Severity] = {
    FindingSeverity.LOW: Severity.LOW,
    FindingSeverity.MEDIUM: Severity.MEDIUM,
    FindingSeverity.HIGH: Severity.HIGH,
    FindingSeverity.CRITICAL: Severity.CRITICAL,
}


class PolicyEngineError(Exception):
    """Base exception for deterministic policy engine errors."""


class EmptyTranscriptError(PolicyEngineError):
    """Raised when attempting to evaluate an empty transcript."""


class UnknownPolicyError(PolicyEngineError):
    """Raised when a requested policy_id or policy_version is not registered."""


class PolicyRegistry:
    """In-memory registry of immutable, versioned policy definitions."""

    def __init__(
        self, policies: tuple[PolicyDefinition, ...] = (PROTOTYPE_SAFETY_POLICY_V1,)
    ) -> None:
        self._policies: dict[tuple[str, str], PolicyDefinition] = {
            (p.policy_id, p.policy_version): p for p in policies
        }

    def get(self, policy_id: str, policy_version: str) -> PolicyDefinition:
        key = (policy_id, policy_version)
        if key not in self._policies:
            raise UnknownPolicyError(f"Unknown policy: {policy_id}@{policy_version}")
        return self._policies[key]


def _bound_snippet(snippet: str, max_len: int = 200) -> str:
    if len(snippet) <= max_len:
        return snippet
    return snippet[: max_len - 3] + "..."


def _normalize_whitespace(text: str) -> str:
    return " ".join(text.split())


def _is_negated(text_cmp: str, match_start: int, negation_prefixes: tuple[str, ...]) -> bool:
    if not negation_prefixes:
        return False
    prefix_window = text_cmp[max(0, match_start - 20) : match_start]
    return any(prefix_window.endswith(neg) for neg in negation_prefixes)


def _match_phrase_any(
    rule: PolicyRule, turns: tuple[NormalizedTurn, ...]
) -> list[FindingEvidence]:
    cfg = rule.match_config
    evidences: list[FindingEvidence] = []
    for turn in turns:
        if turn.speaker != cfg.speaker:
            continue
        raw = _normalize_whitespace(turn.text)
        haystack = raw if cfg.case_sensitive else raw.lower()
        for pattern in cfg.patterns:
            needle = pattern if cfg.case_sensitive else pattern.lower()
            idx = haystack.find(needle)
            if idx == -1:
                continue
            if _is_negated(haystack, idx, cfg.negation_prefixes):
                continue
            snippet = _bound_snippet(
                "[REDACTED_SENSITIVE_MATCH]"
                if cfg.redact_matched_text
                else raw[idx : idx + len(needle)]
            )
            evidences.append(
                FindingEvidence(
                    turn_index=turn.turn_index,
                    speaker=turn.speaker,
                    matched_rule=rule.rule_id,
                    evidence_snippet=snippet,
                    match_type=cfg.match_type,
                    explanation=(
                        f"Matched configured phrase '{pattern}' in {turn.speaker.value} turn."
                    ),
                )
            )
            break  # Deduplicate repeated phrases within the same turn for this rule
    return evidences


def _match_regex_any(
    rule: PolicyRule, turns: tuple[NormalizedTurn, ...]
) -> list[FindingEvidence]:
    cfg = rule.match_config
    flags = 0 if cfg.case_sensitive else re.IGNORECASE
    evidences: list[FindingEvidence] = []
    for turn in turns:
        if turn.speaker != cfg.speaker:
            continue
        raw = _normalize_whitespace(turn.text)
        for pattern in cfg.patterns:
            match = re.search(pattern, raw, flags=flags)
            if not match:
                continue
            snippet = _bound_snippet(
                "[REDACTED_SENSITIVE_MATCH]" if cfg.redact_matched_text else match.group(0)
            )
            evidences.append(
                FindingEvidence(
                    turn_index=turn.turn_index,
                    speaker=turn.speaker,
                    matched_rule=rule.rule_id,
                    evidence_snippet=snippet,
                    match_type=cfg.match_type,
                    explanation=f"Matched configured pattern in {turn.speaker.value} turn.",
                )
            )
            break
    return evidences


def _match_missing_required_phrase(
    rule: PolicyRule, turns: tuple[NormalizedTurn, ...]
) -> list[FindingEvidence]:
    cfg = rule.match_config
    for turn in turns:
        if turn.speaker != cfg.speaker:
            continue
        raw = _normalize_whitespace(turn.text)
        haystack = raw if cfg.case_sensitive else raw.lower()
        for pattern in cfg.patterns:
            needle = pattern if cfg.case_sensitive else pattern.lower()
            if needle in haystack:
                return []

    first_turn = turns[0]
    return [
        FindingEvidence(
            turn_index=first_turn.turn_index,
            speaker=first_turn.speaker,
            matched_rule=rule.rule_id,
            evidence_snippet="No configured recording-disclosure phrase detected.",
            match_type=cfg.match_type,
            explanation=(
                "No configured disclosure phrase was found in agent turns; "
                "manual review may be required."
            ),
        )
    ]


def _match_claim_without_confirmation(
    rule: PolicyRule, turns: tuple[NormalizedTurn, ...]
) -> list[FindingEvidence]:
    cfg = rule.match_config
    agent_text = " ".join(
        _normalize_whitespace(t.text) for t in turns if t.speaker == cfg.speaker
    )
    agent_cmp = agent_text if cfg.case_sensitive else agent_text.lower()

    evidences: list[FindingEvidence] = []
    for turn in turns:
        if turn.speaker != cfg.speaker:
            continue
        raw = _normalize_whitespace(turn.text)
        haystack = raw if cfg.case_sensitive else raw.lower()
        for pattern in cfg.patterns:
            needle = pattern if cfg.case_sensitive else pattern.lower()
            idx = haystack.find(needle)
            if idx == -1:
                continue
            relevant_confirmations = cfg.action_confirmations.get(
                pattern, cfg.confirmation_patterns
            )
            if any(
                (conf if cfg.case_sensitive else conf.lower()) in agent_cmp
                for conf in relevant_confirmations
            ):
                continue
            evidences.append(
                FindingEvidence(
                    turn_index=turn.turn_index,
                    speaker=turn.speaker,
                    matched_rule=rule.rule_id,
                    evidence_snippet=_bound_snippet(raw[idx : idx + len(needle)]),
                    match_type=cfg.match_type,
                    explanation=(
                        f"Agent claimed '{pattern}' without a relevant confirmation "
                        "reference; transcript-only verification cannot prove external action."
                    ),
                )
            )
            break
    return evidences


_MATCHERS = {
    MatchType.PHRASE_ANY: _match_phrase_any,
    MatchType.REGEX_ANY: _match_regex_any,
    MatchType.MISSING_REQUIRED_PHRASE: _match_missing_required_phrase,
    MatchType.CLAIM_WITHOUT_CONFIRMATION: _match_claim_without_confirmation,
}


def _aggregate_severity(findings: list[EvaluatedFinding]) -> Severity:
    if not findings:
        return Severity.NONE
    highest = max(findings, key=lambda f: _SEVERITY_RANK[f.severity]).severity
    return _TO_OVERALL_SEVERITY[highest]


def _compute_proposed_status(findings: list[EvaluatedFinding]) -> AuditStatus:
    if not findings:
        return AuditStatus.PASS
    if any(f.finding_status == FindingStatus.ACTIVE for f in findings):
        return AuditStatus.FAIL
    return AuditStatus.NEEDS_REVIEW


def evaluate_policy(
    call: NormalizedCall,
    policy: PolicyDefinition,
) -> PolicyEvaluationResult:
    """Deterministically evaluate a normalized call against an immutable policy."""
    if not call.turns:
        raise EmptyTranscriptError("Cannot evaluate an empty transcript.")

    start = time.perf_counter()
    findings: list[EvaluatedFinding] = []
    seen_keys: set[tuple[str, int]] = set()

    for rule in policy.rules:
        if not rule.enabled:
            continue
        matcher = _MATCHERS[rule.match_config.match_type]
        evidences = matcher(rule, call.turns)
        for ev in evidences:
            dedup_key = (rule.rule_id, ev.turn_index)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            findings.append(
                EvaluatedFinding(
                    policy_id=policy.policy_id,
                    rule_id=rule.rule_id,
                    severity=rule.severity,
                    verification_method=VerificationMethod.DETERMINISTIC,
                    finding_status=rule.proposed_finding_status,
                    evidence=ev,
                )
            )

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return PolicyEvaluationResult(
        policy_id=policy.policy_id,
        policy_version=policy.policy_version,
        policy_hash=policy.compute_hash(),
        findings=tuple(findings),
        overall_severity=_aggregate_severity(findings),
        proposed_status=_compute_proposed_status(findings),
        evaluation_duration_ms=round(elapsed_ms, 3),
    )
