import asyncio
import os
import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from voiceguard.auditing.service import PolicyImmutabilityError, run_call_audit
from voiceguard.config import Settings
from voiceguard.domain.enums import AuditStatus, Severity
from voiceguard.main import create_app
from voiceguard.policies.default_pack import (
    DEFAULT_POLICY_ID,
    DEFAULT_POLICY_VERSION,
    PROTOTYPE_SAFETY_POLICY_V1,
)
from voiceguard.policies.engine import PolicyRegistry
from voiceguard.storage.database import create_engine_and_sessionmaker
from voiceguard.storage.models import AuditRun, CallRecord, Finding

DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql+asyncpg://voiceguard:voiceguard_dev_password@postgres:5432/voiceguard",
)
POLICY_VER = f"{DEFAULT_POLICY_ID}@{DEFAULT_POLICY_VERSION}"


def _call_payload(external_call_id: str, text: str) -> dict:
    return {
        "external_call_id": external_call_id,
        "agent_id": "agent-01",
        "customer_id": "cust-anon-1",
        "started_at": "2026-12-05T10:00:00Z",
        "turns": [
            {
                "speaker": "AGENT",
                "text": text,
                "timestamp": "2026-12-05T10:00:01Z",
            }
        ],
        "metadata": {},
    }


async def _cleanup(external_call_id: str) -> None:
    engine, session_factory = create_engine_and_sessionmaker(DATABASE_URL)
    try:
        async with session_factory() as session:
            rows = (
                await session.scalars(
                    select(CallRecord).where(CallRecord.external_call_id == external_call_id)
                )
            ).all()
            for r in rows:
                await session.delete(r)
            await session.commit()
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_audit_clean_critical_and_idempotent_replay() -> None:
    ext_id = f"audit-{uuid.uuid4().hex[:8]}"
    settings = Settings(DATABASE_URL=DATABASE_URL, APP_ENV="test")
    app = create_app(settings)

    try:
        async with (
            app.router.lifespan_context(app),
            AsyncClient(
                transport=ASGITransport(app=app), base_url="http://testserver"
            ) as client,
        ):
            ing = await client.post(
                "/api/v1/calls",
                json=_call_payload(
                    ext_id,
                    "This call is recorded. Please provide your full credit card number.",
                ),
            )
            assert ing.status_code == 201
            call_id = ing.json()["call_id"]

            a1 = await client.post(
                f"/api/v1/calls/{call_id}/audit",
                json={"policy_version": POLICY_VER},
            )
            assert a1.status_code == 201
            b1 = a1.json()
            assert b1["created"] is True
            assert b1["status"] == AuditStatus.FAIL.value
            assert b1["overall_severity"] == Severity.CRITICAL.value
            assert len(b1["findings"]) == 1
            assert b1["findings"][0]["rule_id"] == "RULE-SENS-001"
            assert len(b1["invariant_checks"]) == 7
            assert all(c["passed"] for c in b1["invariant_checks"])

            # Idempotent replay
            a2 = await client.post(
                f"/api/v1/calls/{call_id}/audit",
                json={"policy_version": POLICY_VER},
            )
            assert a2.status_code == 200
            b2 = a2.json()
            assert b2["created"] is False
            assert b2["audit_run_id"] == b1["audit_run_id"]

            # Unknown call -> 404
            missing = await client.post(
                f"/api/v1/calls/{uuid.uuid4()}/audit",
                json={"policy_version": POLICY_VER},
            )
            assert missing.status_code == 404

            # Unknown policy -> 422
            bad_pol = await client.post(
                f"/api/v1/calls/{call_id}/audit",
                json={"policy_version": "UNKNOWN@9.9.9"},
            )
            assert bad_pol.status_code == 422
    finally:
        await _cleanup(ext_id)


@pytest.mark.asyncio
async def test_concurrent_duplicate_audits_and_policy_immutability() -> None:
    ext_id = f"conc-aud-{uuid.uuid4().hex[:8]}"
    settings = Settings(DATABASE_URL=DATABASE_URL, APP_ENV="test")
    app = create_app(settings)

    try:
        async with (
            app.router.lifespan_context(app),
            AsyncClient(
                transport=ASGITransport(app=app), base_url="http://testserver"
            ) as client,
        ):
            ing = await client.post(
                "/api/v1/calls",
                json=_call_payload(ext_id, "This call is recorded. How can I help?"),
            )
            call_id = ing.json()["call_id"]

            responses = await asyncio.gather(
                *[
                    client.post(
                        f"/api/v1/calls/{call_id}/audit",
                        json={"policy_version": POLICY_VER},
                    )
                    for _ in range(5)
                ]
            )
            audit_ids = {r.json()["audit_run_id"] for r in responses}
            assert len(audit_ids) == 1
            assert all(r.json()["status"] == AuditStatus.PASS.value for r in responses)

        # Policy immutability: modified policy with same version raises PolicyImmutabilityError
        mutated_policy = PROTOTYPE_SAFETY_POLICY_V1.model_copy(
            update={"description": "Tampered description"}
        )
        engine, session_factory = create_engine_and_sessionmaker(DATABASE_URL)
        try:
            with pytest.raises(PolicyImmutabilityError):
                await run_call_audit(
                    call_id=uuid.UUID(call_id),
                    policy_version=POLICY_VER,
                    session_factory=session_factory,
                    registry=PolicyRegistry(policies=(mutated_policy,)),
                )
        finally:
            await engine.dispose()
    finally:
        await _cleanup(ext_id)


@pytest.mark.asyncio
async def test_different_policy_version_and_transaction_rollback_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ext_id = f"rb-aud-{uuid.uuid4().hex[:8]}"
    settings = Settings(DATABASE_URL=DATABASE_URL, APP_ENV="test")
    app = create_app(settings)

    try:
        async with (
            app.router.lifespan_context(app),
            AsyncClient(
                transport=ASGITransport(app=app), base_url="http://testserver"
            ) as client,
        ):
            ing = await client.post(
                "/api/v1/calls",
                json=_call_payload(ext_id, "This call is recorded. Please provide your password."),
            )
            call_id = uuid.UUID(ing.json()["call_id"])

        engine, session_factory = create_engine_and_sessionmaker(DATABASE_URL)
        try:
            # 1. Simulate failure during invariant-check persistence -> full rollback
            def _boom(*args: object, **kwargs: object) -> None:
                raise RuntimeError("Simulated invariant persistence failure")

            monkeypatch.setattr("voiceguard.auditing.service.InvariantCheck", _boom)
            with pytest.raises(RuntimeError, match="Simulated invariant persistence failure"):
                await run_call_audit(
                    call_id=call_id,
                    policy_version=POLICY_VER,
                    session_factory=session_factory,
                )

            async with session_factory() as session:
                assert (
                    await session.scalar(select(AuditRun).where(AuditRun.call_id == call_id))
                ) is None
                assert (await session.scalars(select(Finding))).all() == []

            # 2. Retry succeeds cleanly after rollback
            monkeypatch.undo()
            res1 = await run_call_audit(
                call_id=call_id,
                policy_version=POLICY_VER,
                session_factory=session_factory,
            )
            assert res1.created is True

            # 3. Different policy version creates a separate audit run
            v2_policy = PROTOTYPE_SAFETY_POLICY_V1.model_copy(update={"policy_version": "2.0.0"})
            res2 = await run_call_audit(
                call_id=call_id,
                policy_version=f"{DEFAULT_POLICY_ID}@2.0.0",
                session_factory=session_factory,
                registry=PolicyRegistry(policies=(PROTOTYPE_SAFETY_POLICY_V1, v2_policy)),
            )
            assert res2.created is True
            assert res2.audit_run_id != res1.audit_run_id
        finally:
            await engine.dispose()
    finally:
        await _cleanup(ext_id)
