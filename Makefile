.PHONY: install run test lint format check

install:
	uv sync --frozen

run:
	docker compose up --build

test:
	uv run pytest -v

lint:
	uv run ruff check src tests

format:
	uv run ruff format src tests

check: lint test
