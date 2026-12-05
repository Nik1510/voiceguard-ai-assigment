from httpx import ASGITransport, AsyncClient

from voiceguard.config import Settings
from voiceguard.main import create_app


async def test_health_endpoint() -> None:
    settings = Settings(
        DATABASE_URL="postgresql+asyncpg://voiceguard:voiceguard_dev_password@localhost:5432/voiceguard",
        APP_ENV="test",
    )
    app = create_app(settings)

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        response = await client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "VoiceGuard AI"
    assert body["version"] == "0.1.0"
