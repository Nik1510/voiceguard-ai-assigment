import asyncio
import time
import uuid
from datetime import datetime

import structlog
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from voiceguard.auditing.invariants import (
    guard_finding_status_transition,
    verify_audit_invariants,
)
from voiceguard.domain.enums import (
    AuditStatus,
    FindingSeverity,
    FindingStatus,
    Speaker,
    VerificationMethod,
)
from voiceguard.domain.schemas import (
    AuditRunResponse,
    FindingResponse,
    InvariantCheckResponse,
)
from voiceguard.ingestion.normalizer import NormalizedCall, NormalizedTurn
from voiceguard.llm.provider import LLMDecision, LLMProvider, LLMReviewResponse, NoOpLLMProvider
from voiceguard.policies.engine import PolicyRegistry, UnknownPolicyError, evaluate_policy
from voiceguard.storage.models import AuditRun, CallRecord, Finding, InvariantCheck

logger = structlog.get_logger(__name__)

_UNIQUE_AUDIT_CONSTRAINT = "uq_audit_runs_call_policy"


class CallNotFoundError(Exception):
    """Raised when the requested call_id does not exist."""


class PolicyImmutabilityError(Exception):
    """Raised when an existing audit's policy_hash conflicts with the registered policy."""


def _is_duplicate_audit_conflict(exc: IntegrityError) -> bool:
    orig = exc.orig
    pgcode = getattr(orig, "pgcode", None) or getattr(orig, "sqlstate", None)
    return pgcode == "23505" and _UNIQUE_AUDIT_CONSTRAINT in str(orig)


def _parse_policy_identifier(raw_policy_version: str) -> tuple[str, str]:
    if "@" not in raw_policy_version:
        raise UnknownPolicyError(
            f"Invalid policy_version '{raw_policy_version}'; expected '<policy_id>@<version>'."
        )
    policy_id, version = raw_policy_version.split("@", 1)
    return policy_id, version


def _reconstruct_normalized_call(call: CallRecord) -> NormalizedCall:
    turns = tuple(
        NormalizedTurn(
            turn_index=int(t["turn_index"]),
            speaker=Speaker(t["speaker"]),
            text=str(t["text"]),
            timestamp=datetime.fromisoformat(str(t["timestamp"])),
        )
        for t in call.normalized_turns
    )
    return NormalizedCall(
        external_call_id=call.external_call_id,
        agent_id=call.agent_id,
        customer_id=call.customer_id,
        started_at=call.started_at,
        turns=turns,
        metadata=call.call_metadata,
    )


def _to_response(audit: AuditRun, created: bool) -> AuditRunResponse:
    return AuditRunResponse(
        audit_run_id=audit.id,
        call_id=audit.call_id,
        policy_version=audit.policy_version,
        policy_hash=audit.policy_hash,
        status=audit.status,
        overall_severity=audit.overall_severity,
        processing_time_ms=audit.processing_time_ms,
        llm_used=audit.llm_used,
        findings=[
            FindingResponse(
                id=f.id,
                policy_id=f.policy_id,
                rule_id=f.rule_id,
                severity=f.severity,
                verification_method=f.verification_method,
                finding_status=f.finding_status,
                evidence=f.evidence,
            )
            for f in audit.findings
        ],
        invariant_checks=[
            InvariantCheckResponse(
                id=c.id,
                invariant_name=c.invariant_name,
                passed=c.passed,
                details=c.details,
            )
            for c in audit.invariant_checks
        ],
        created_at=audit.created_at,
        created=created,
    )


async def _fetch_existing_audit(
    session: AsyncSession, call_id: uuid.UUID, policy_version: str
) -> AuditRun | None:
    return await session.scalar(
        select(AuditRun)
        .options(selectinload(AuditRun.findings), selectinload(AuditRun.invariant_checks))
        .where(AuditRun.call_id == call_id, AuditRun.policy_version == policy_version)
    )


async def _apply_optional_llm_review(
    call: CallRecord,
    finding_models: list[Finding],
    llm_provider: LLMProvider,
    timeout_s: float,
) -> tuple[bool, str | None]:
    if isinstance(llm_provider, NoOpLLMProvider):
        return False, None

    eligible = [
        f
        for f in finding_models
        if f.finding_status == FindingStatus.UNCERTAIN
        and f.severity != FindingSeverity.CRITICAL
    ]
    if not eligible:
        return False, None

    payload = [
        {
            "rule_id": f.rule_id,
            "severity": f.severity.value,
            "evidence": f.evidence,
        }
        for f in eligible
    ]
    try:
        raw_resp = await asyncio.wait_for(
            llm_provider.review_ambiguous_findings(call.normalized_turns, payload),
            timeout=timeout_s,
        )
        validated = LLMReviewResponse.model_validate(raw_resp)
    except (TimeoutError, ValidationError, Exception) as exc:
        return False, f"{type(exc).__name__}: LLM review failed safely"

    num_turns = len(call.normalized_turns)
    for item in validated.reviews:
        if any(idx < 0 or idx >= num_turns for idx in item.evidence_turn_indices):
            return False, "InvalidEvidenceReference: out-of-bounds turn index"

    by_rule = {f.rule_id: f for f in eligible}
    decision_map = {
        LLMDecision.CONFIRMED: FindingStatus.CONFIRMED,
        LLMDecision.DISMISSED: FindingStatus.DISMISSED,
        LLMDecision.UNCERTAIN: FindingStatus.UNCERTAIN,
    }
    for item in validated.reviews:
        target = by_rule.get(item.rule_id)
        if target is None:
            continue
        new_status = decision_map[item.decision]
        guard_finding_status_transition(target, new_status)
        target.finding_status = new_status
        target.verification_method = VerificationMethod.HYBRID_LLM

    return True, None


async def run_call_audit(
    call_id: uuid.UUID,
    policy_version: str,
    session_factory: async_sessionmaker[AsyncSession],
    registry: PolicyRegistry | None = None,
    llm_provider: LLMProvider | None = None,
    llm_timeout_s: float = 3.0,
) -> AuditRunResponse:
    """Orchestrate deterministic policy evaluation, invariant verification, and persistence."""
    start_ns = time.monotonic_ns()
    policy_registry = registry or PolicyRegistry()
    policy_id, version = _parse_policy_identifier(policy_version)
    policy = policy_registry.get(policy_id, version)
    expected_hash = policy.compute_hash()

    async with session_factory() as session:
        call = await session.scalar(select(CallRecord).where(CallRecord.id == call_id))
        if call is None:
            raise CallNotFoundError(f"Call '{call_id}' not found.")

        existing = await _fetch_existing_audit(session, call_id, policy_version)
        if existing is not None:
            if existing.policy_hash != expected_hash:
                raise PolicyImmutabilityError(
                    f"Policy '{policy_version}' hash mismatch against existing audit."
                )
            return _to_response(existing, created=False)

        normalized_call = _reconstruct_normalized_call(call)
        eval_result = evaluate_policy(normalized_call, policy)
        elapsed_ms = round((time.monotonic_ns() - start_ns) / 1_000_000.0, 3)

        audit_run = AuditRun(
            call_id=call.id,
            policy_version=policy_version,
            policy_hash=expected_hash,
            status=eval_result.proposed_status,
            overall_severity=eval_result.overall_severity,
            processing_time_ms=elapsed_ms,
            llm_used=False,
        )
        try:
            session.add(audit_run)
            await session.flush()

            finding_models = [
                Finding(
                    audit_run_id=audit_run.id,
                    policy_id=f.policy_id,
                    rule_id=f.rule_id,
                    severity=f.severity,
                    verification_method=f.verification_method,
                    finding_status=f.finding_status,
                    evidence=f.evidence.model_dump(mode="json"),
                )
                for f in eval_result.findings
            ]
            session.add_all(finding_models)
            await session.flush()

            provider = llm_provider or NoOpLLMProvider()
            llm_used, llm_error = await _apply_optional_llm_review(
                call=call,
                finding_models=finding_models,
                llm_provider=provider,
                timeout_s=llm_timeout_s,
            )
            audit_run.llm_used = llm_used
            audit_run.llm_error = llm_error
            if llm_used and audit_run.status != AuditStatus.FAIL:
                if any(
                    f.finding_status in (FindingStatus.ACTIVE, FindingStatus.CONFIRMED)
                    for f in finding_models
                ):
                    audit_run.status = AuditStatus.FAIL
                elif any(f.finding_status == FindingStatus.UNCERTAIN for f in finding_models):
                    audit_run.status = AuditStatus.NEEDS_REVIEW
                else:
                    audit_run.status = AuditStatus.PASS
            await session.flush()

            persisted_findings = list(
                (
                    await session.scalars(
                        select(Finding).where(Finding.audit_run_id == audit_run.id)
                    )
                ).all()
            )
            all_passed, outcomes = verify_audit_invariants(call, audit_run, persisted_findings)
            if not all_passed and audit_run.status == AuditStatus.PASS:
                audit_run.status = AuditStatus.FAIL

            check_models = [
                InvariantCheck(
                    audit_run_id=audit_run.id,
                    invariant_name=o.invariant_name,
                    passed=o.passed,
                    details=o.details,
                )
                for o in outcomes
            ]
            session.add_all(check_models)

            await session.commit()
        except IntegrityError as exc:
            await session.rollback()
            if not _is_duplicate_audit_conflict(exc):
                raise
            winner = await _fetch_existing_audit(session, call_id, policy_version)
            if winner is None:
                raise
            if winner.policy_hash != expected_hash:
                raise PolicyImmutabilityError(
                    f"Policy '{policy_version}' hash mismatch against existing audit."
                ) from exc
            return _to_response(winner, created=False)

        persisted = await _fetch_existing_audit(session, call_id, policy_version)
        assert persisted is not None
        logger.info(
            "audit_run_completed",
            audit_run_id=str(persisted.id),
            call_id=str(call_id),
            policy_version=policy_version,
            status=persisted.status.value,
            findings_count=len(persisted.findings),
        )
        return _to_response(persisted, created=True)
