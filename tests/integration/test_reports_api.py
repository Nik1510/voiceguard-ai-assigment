import os
import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from voiceguard.config import Settings
from voiceguard.main import create_app
from voiceguard.policies.default_pack import DEFAULT_POLICY_ID, DEFAULT_POLICY_VERSION
from voiceguard.storage.database import create_engine_and_sessionmaker
from voiceguard.storage.models import CallRecord

DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql+asyncpg://voiceguard:voiceguard_dev_password@postgres:5432/voiceguard",
)
POLICY_VER = f"{DEFAULT_POLICY_ID}@{DEFAULT_POLICY_VERSION}"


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
async def test_reports_summary_list_and_detail() -> None:
    ext_id = f"rep-{uuid.uuid4().hex[:8]}"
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
                json={
                    "external_call_id": ext_id,
                    "agent_id": "agent-rep-01",
                    "started_at": "2026-12-05T10:00:00Z",
                    "turns": [
                        {
                            "speaker": "AGENT",
                            "text": "This call is recorded. Please share your password.",
                            "timestamp": "2026-12-05T10:00:01Z",
                        }
                    ],
                },
            )
            call_id = ing.json()["call_id"]
            aud = await client.post(
                f"/api/v1/calls/{call_id}/audit",
                json={"policy_version": POLICY_VER},
            )
            audit_run_id = aud.json()["audit_run_id"]

            summary = await client.get("/api/v1/reports/summary")
            assert summary.status_code == 200
            s_body = summary.json()
            assert s_body["total_calls"] >= 1
            assert s_body["total_audit_runs"] >= 1
            assert s_body["status_counts"]["FAIL"] >= 1
            assert s_body["finding_severity_counts"]["CRITICAL"] >= 1

            listing = await client.get(
                "/api/v1/reports/audits",
                params={"agent_id": "agent-rep-01", "status": "FAIL", "limit": 10},
            )
            assert listing.status_code == 200
            l_body = listing.json()
            assert l_body["total"] >= 1
            assert any(i["audit_run_id"] == audit_run_id for i in l_body["items"])

            detail = await client.get(f"/api/v1/reports/audits/{audit_run_id}")
            assert detail.status_code == 200
            assert detail.json()["audit_run_id"] == audit_run_id
            assert len(detail.json()["findings"]) == 1

            missing = await client.get(f"/api/v1/reports/audits/{uuid.uuid4()}")
            assert missing.status_code == 404

            bad_dates = await client.get(
                "/api/v1/reports/audits",
                params={
                    "started_from": "2026-12-06T00:00:00Z",
                    "started_to": "2026-12-05T00:00:00Z",
                },
            )
            assert bad_dates.status_code == 422
    finally:
        await _cleanup(ext_id)
