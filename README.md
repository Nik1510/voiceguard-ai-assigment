# VoiceGuard AI

AI Voice Agent Safety & Invariant Verification Framework.

## Quick Start (Docker Compose)

```bash
cp .env.example .env
docker compose up --build
```

## Developer Commands

### Linux / macOS (`make`)
- `make install` — Install pinned dependencies with `uv sync --frozen`
- `make run` — Build and start PostgreSQL + API via Docker Compose
- `make test` — Run `pytest`
- `make lint` — Run `ruff check`
- `make format` — Run `ruff format`
- `make check` — Run `lint` and `test`

### Windows PowerShell Alternatives
- Install: `uv sync --frozen`
- Run: `docker compose up --build`
- Test: `uv run pytest -v`
- Lint: `uv run ruff check src tests`
- Format: `uv run ruff format src tests`
