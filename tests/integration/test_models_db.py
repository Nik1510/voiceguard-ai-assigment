import os
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from voiceguard.domain.enums import (
    AuditStatus,
    FindingSeverity,
    FindingStatus,
    Severity,
    VerificationMethod,
)
from voiceguard.storage.database import create_engine_and_sessionmaker
from voiceguard.storage.models import AuditRun, CallRecord, Finding, InvariantCheck

DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql+asyncpg://voiceguard:voiceguard_dev_password@postgres:5432/voiceguard",
)


def _make_call(external_id: str | None = None, transcript_hash: str | None = None) -> CallRecord:
    return CallRecord(
        external_call_id=external_id or f"call-{uuid.uuid4().hex[:8]}",
        transcript_hash=transcript_hash or uuid.uuid4().hex * 2,
        agent_id="agent-01",
        customer_id="cust-anon-1",
        started_at=datetime.now(UTC),
        normalized_turns=[{"speaker": "AGENT", "text": "Hello", "turn_index": 0}],
        call_metadata={"channel": "inbound"},
    )


@pytest.mark.asyncio
async def test_insert_all_four_tables_and_uuid_generation() -> None:
    engine, session_factory = create_engine_and_sessionmaker(DATABASE_URL)
    try:
        async with session_factory() as session:
            call = _make_call()
            audit = AuditRun(
                call=call,
                policy_version="1.0.0",
                policy_hash="a" * 64,
                status=AuditStatus.FAIL,
                overall_severity=Severity.HIGH,
                processing_time_ms=12.5,
                llm_used=False,
            )
            finding = Finding(
                audit_run=audit,
                policy_id="POL-001",
                rule_id="RULE-PII-01",
                severity=FindingSeverity.HIGH,
                verification_method=VerificationMethod.DETERMINISTIC,
                finding_status=FindingStatus.ACTIVE,
                evidence={"turn_indices": [0], "matched_text": "123-45-6789"},
            )
            check = InvariantCheck(
                audit_run=audit,
                invariant_name="evidence_completeness",
                passed=True,
                details="All findings have valid evidence.",
            )
            session.add_all([call, audit, finding, check])
            await session.commit()

            assert isinstance(call.id, uuid.UUID)
            assert isinstance(audit.id, uuid.UUID)
            assert isinstance(finding.id, uuid.UUID)
            assert isinstance(check.id, uuid.UUID)

            # Cleanup
            await session.delete(call)
            await session.commit()
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_duplicate_call_rejected_by_unique_constraint() -> None:
    engine, session_factory = create_engine_and_sessionmaker(DATABASE_URL)
    ext_id = f"dup-call-{uuid.uuid4().hex[:8]}"
    t_hash = "b" * 64
    try:
        async with session_factory() as session:
            c1 = _make_call(external_id=ext_id, transcript_hash=t_hash)
            session.add(c1)
            await session.commit()

            c2 = _make_call(external_id=ext_id, transcript_hash=t_hash)
            session.add(c2)
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

            await session.delete(c1)
            await session.commit()
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_duplicate_audit_run_rejected_by_unique_constraint() -> None:
    engine, session_factory = create_engine_and_sessionmaker(DATABASE_URL)
    try:
        async with session_factory() as session:
            call = _make_call()
            a1 = AuditRun(
                call=call,
                policy_version="1.0.0",
                policy_hash="c" * 64,
                status=AuditStatus.PASS,
                overall_severity=Severity.NONE,
                processing_time_ms=5.0,
                llm_used=False,
            )
            session.add_all([call, a1])
            await session.commit()

            a2 = AuditRun(
                call_id=call.id,
                policy_version="1.0.0",
                policy_hash="c" * 64,
                status=AuditStatus.PASS,
                overall_severity=Severity.NONE,
                processing_time_ms=4.0,
                llm_used=False,
            )
            session.add(a2)
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

            await session.delete(call)
            await session.commit()
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_foreign_key_and_invalid_enum_rejected() -> None:
    engine, session_factory = create_engine_and_sessionmaker(DATABASE_URL)
    try:
        async with session_factory() as session:
            orphan_audit = AuditRun(
                call_id=uuid.uuid4(),
                policy_version="1.0.0",
                policy_hash="d" * 64,
                status=AuditStatus.PASS,
                overall_severity=Severity.NONE,
                processing_time_ms=1.0,
                llm_used=False,
            )
            session.add(orphan_audit)
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

            with pytest.raises(DBAPIError):
                await session.execute(
                    text("SELECT 'INVALID_STATUS'::audit_status")
                )
            await session.rollback()
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_cascade_delete_and_rollback() -> None:
    engine, session_factory = create_engine_and_sessionmaker(DATABASE_URL)
    try:
        async with session_factory() as session:
            call = _make_call()
            audit = AuditRun(
                call=call,
                policy_version="2.0.0",
                policy_hash="e" * 64,
                status=AuditStatus.FAIL,
                overall_severity=Severity.CRITICAL,
                processing_time_ms=8.0,
                llm_used=False,
            )
            finding = Finding(
                audit_run=audit,
                policy_id="POL-002",
                rule_id="RULE-CRIT-01",
                severity=FindingSeverity.CRITICAL,
                verification_method=VerificationMethod.DETERMINISTIC,
                finding_status=FindingStatus.ACTIVE,
                evidence={"turn_indices": [0], "matched_text": "secret"},
            )
            check = InvariantCheck(
                audit_run=audit,
                invariant_name="critical_immutability",
                passed=True,
                details="Verified.",
            )
            session.add_all([call, audit, finding, check])
            await session.commit()

            call_id = call.id
            audit_id = audit.id

            await session.delete(call)
            await session.commit()

            assert (
                await session.scalar(select(CallRecord).where(CallRecord.id == call_id))
            ) is None
            assert (await session.scalar(select(AuditRun).where(AuditRun.id == audit_id))) is None
            assert (
                await session.scalar(select(Finding).where(Finding.audit_run_id == audit_id))
            ) is None
            assert (
                await session.scalar(
                    select(InvariantCheck).where(InvariantCheck.audit_run_id == audit_id)
                )
            ) is None
    finally:
        await engine.dispose()
