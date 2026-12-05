import pytest
from pydantic import ValidationError

from voiceguard.config import Settings


def test_valid_settings() -> None:
    settings = Settings(
        DATABASE_URL="postgresql+asyncpg://user:pass@localhost:5432/voiceguard",
        APP_ENV="test",
        LOG_LEVEL="DEBUG",
        DB_POOL_SIZE=5,
        DB_MAX_OVERFLOW=2,
    )
    assert settings.APP_ENV == "test"
    assert settings.DB_POOL_SIZE == 5


def test_invalid_database_scheme_rejected() -> None:
    with pytest.raises(ValidationError, match="postgresql\\+asyncpg"):
        Settings(DATABASE_URL="sqlite+aiosqlite:///./test.db")


def test_invalid_pool_size_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(
            DATABASE_URL="postgresql+asyncpg://user:pass@localhost:5432/voiceguard",
            DB_POOL_SIZE=0,
        )


def test_invalid_app_env_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(
            DATABASE_URL="postgresql+asyncpg://user:pass@localhost:5432/voiceguard",
            APP_ENV="staging",  # type: ignore[arg-type]
        )
