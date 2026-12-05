import os

import pytest
from httpx import ASGITransport, AsyncClient

from voiceguard.config import Settings
from voiceguard.main import create_app


@pytest.mark.asyncio
async def test_readiness_endpoint_against_postgres() -> None:
    database_url = os.environ.get(
        "DATABASE_URL",
        "postgresql+asyncpg://voiceguard:voiceguard_dev_password@postgres:5432/voiceguard",
    )
    settings = Settings(DATABASE_URL=database_url, APP_ENV="test")
    app = create_app(settings)

    async with (
        app.router.lifespan_context(app),
        AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        response = await client.get("/ready")

    assert response.status_code == 200
    assert response.json() == {"status": "ready", "database": "connected"}
