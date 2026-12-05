import asyncio
import os
import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from voiceguard.config import Settings
from voiceguard.main import create_app
from voiceguard.storage.database import create_engine_and_sessionmaker
from voiceguard.storage.models import CallRecord

DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql+asyncpg://voiceguard:voiceguard_dev_password@postgres:5432/voiceguard",
)


def _sample_payload(external_call_id: str, text: str = "Hello, how can I help?") -> dict:
    return {
        "external_call_id": external_call_id,
        "agent_id": "agent-voice-01",
        "customer_id": "cust-anon-1",
        "started_at": "2026-12-05T10:00:00Z",
        "turns": [
            {
                "speaker": "AGENT",
                "text": text,
                "timestamp": "2026-12-05T10:00:01Z",
            }
        ],
        "metadata": {"channel": "inbound"},
    }


async def _cleanup_calls(external_call_id: str) -> None:
    engine, session_factory = create_engine_and_sessionmaker(DATABASE_URL)
    try:
        async with session_factory() as session:
            rows = (
                await session.scalars(
                    select(CallRecord).where(CallRecord.external_call_id == external_call_id)
                )
            ).all()
            for row in rows:
                await session.delete(row)
            await session.commit()
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_ingest_call_and_idempotent_replay() -> None:
    ext_id = f"call-{uuid.uuid4().hex[:10]}"
    settings = Settings(DATABASE_URL=DATABASE_URL, APP_ENV="test")
    app = create_app(settings)

    try:
        async with (
            app.router.lifespan_context(app),
            AsyncClient(
                transport=ASGITransport(app=app), base_url="http://testserver"
            ) as client,
        ):
            r1 = await client.post("/api/v1/calls", json=_sample_payload(ext_id))
            assert r1.status_code == 201
            b1 = r1.json()
            assert b1["created"] is True
            assert b1["external_call_id"] == ext_id

            # Duplicate submission
            r2 = await client.post("/api/v1/calls", json=_sample_payload(ext_id))
            assert r2.status_code == 200
            b2 = r2.json()
            assert b2["created"] is False
            assert b2["call_id"] == b1["call_id"]
            assert b2["transcript_hash"] == b1["transcript_hash"]

            # Changed transcript with same external_call_id creates a new record
            r3 = await client.post(
                "/api/v1/calls",
                json=_sample_payload(ext_id, text="Different transcript content."),
            )
            assert r3.status_code == 201
            b3 = r3.json()
            assert b3["created"] is True
            assert b3["call_id"] != b1["call_id"]
            assert b3["transcript_hash"] != b1["transcript_hash"]
    finally:
        await _cleanup_calls(ext_id)


@pytest.mark.asyncio
async def test_concurrent_duplicate_submissions_resolve_to_single_call() -> None:
    ext_id = f"conc-{uuid.uuid4().hex[:10]}"
    payload = _sample_payload(ext_id)
    settings = Settings(DATABASE_URL=DATABASE_URL, APP_ENV="test")
    app = create_app(settings)

    try:
        async with (
            app.router.lifespan_context(app),
            AsyncClient(
                transport=ASGITransport(app=app), base_url="http://testserver"
            ) as client,
        ):
            responses = await asyncio.gather(
                *[client.post("/api/v1/calls", json=payload) for _ in range(5)]
            )

        statuses = [r.status_code for r in responses]
        call_ids = {r.json()["call_id"] for r in responses}
        created_flags = [r.json()["created"] for r in responses]

        assert all(s in (200, 201) for s in statuses)
        assert len(call_ids) == 1
        assert created_flags.count(True) == 1
        assert created_flags.count(False) == 4
    finally:
        await _cleanup_calls(ext_id)
