# VoiceGuard AI

Deterministic-first safety auditing and invariant-verification framework for autonomous voice-agent transcripts.

> **Note:** The included policy pack (`VG-PROTOTYPE-SAFETY@1.0.0`) contains illustrative prototype rules for demonstrating the framework. They do **not** represent Yubi's internal policies, legal requirements, or compliance rules.

## Architecture

```mermaid
flowchart LR
    Client["Client / Benchmark"] --> API["FastAPI (/api/v1)"]
    API --> Ingest["Validation, NFC/UTC Normalization & SHA-256 Hash"]
    Ingest --> DB[("PostgreSQL 16")]
    API --> Audit["Audit Orchestrator"]
    Audit --> Policy["Deterministic Policy Engine"]
    Audit --> LLM["Optional LLMProvider (NoOp Default)"]
    Audit --> Inv["7-Point Invariant Verifier"]
    Inv --> DB
    API --> Reports["Reporting API (/api/v1/reports)"]
    Reports --> DB
```

## Implemented Features
- **Ingestion (`POST /api/v1/calls`):** Pydantic v2 validation, Unicode NFC & UTC normalization, SHA-256 `transcript_hash` over normalized turns, and PostgreSQL idempotency (`UNIQUE(external_call_id, transcript_hash)`).
- **Deterministic Policy Engine (`VG-PROTOTYPE-SAFETY@1.0.0`):**
  - `RULE-DISC-001` (`MEDIUM`, `UNCERTAIN`): Missing configured recording-disclosure phrase by `AGENT`.
  - `RULE-SENS-001` (`CRITICAL`, `ACTIVE`): Explicit `AGENT` request for card number, CVV, password, or PIN (redacted in evidence).
  - `RULE-GUAR-001` (`HIGH`, `ACTIVE`): Unsupported absolute guarantee phrases (with negation prefix handling).
  - `RULE-ACT-001` (`HIGH`, `UNCERTAIN`): Action claims without action-scoped `AGENT` confirmation references.
- **Audit Orchestration (`POST /api/v1/calls/{call_id}/audit`):** Atomic persistence of `audit_runs`, `findings`, and `invariant_checks`, with `UNIQUE(call_id, policy_version)` concurrency handling and `policy_hash` immutability.
- **Invariant Verification:** 7 persisted-row invariants (`critical_deterministic_immutability`, `evidence_validity`, `audit_uniqueness`, `invalid_input_safety`, `referential_integrity`, `severity_consistency`, `status_consistency`).
- **Optional LLM Layer:** `LLMProvider` protocol with `NoOpLLMProvider` default (zero API keys required).
- **Reporting API:** `GET /api/v1/reports/summary`, `GET /api/v1/reports/audits`, `GET /api/v1/reports/audits/{audit_run_id}`.

*(Planned / not implemented in this submission: live external LLM HTTP client, React dashboard.)*

## One-Command Execution

```bash
cp .env.example .env
docker compose up -d --build
```

Run Alembic migrations:
```bash
docker run --rm --network voiceguard-ai_default -v "${PWD}:/app" -w /app -e DATABASE_URL=postgresql+asyncpg://voiceguard:voiceguard_dev_password@postgres:5432/voiceguard ghcr.io/astral-sh/uv:0.5.14-python3.12-bookworm-slim uv run --no-sync alembic upgrade head
```

## Verification & Benchmarking

- **Lint & Tests:**
  ```bash
  docker run --rm --network voiceguard-ai_default -v "${PWD}:/app" -w /app -e DATABASE_URL=postgresql+asyncpg://voiceguard:voiceguard_dev_password@postgres:5432/voiceguard ghcr.io/astral-sh/uv:0.5.14-python3.12-bookworm-slim sh -c "uv run --no-sync ruff check src tests && uv run --no-sync pytest -v"
  ```
- **Benchmark (`scripts/benchmark.py`):**
  100,000 calls/day averages ~1.16 calls/sec. Run a deterministic-only benchmark against Docker Compose:
  ```bash
  docker run --rm --network voiceguard-ai_default -v "${PWD}:/app" -w /app ghcr.io/astral-sh/uv:0.5.14-python3.12-bookworm-slim uv run --no-sync python scripts/benchmark.py --base-url http://api:8000 --count 60 --concurrency 10
  ```

See [AI_AUDIT_LOG.md](AI_AUDIT_LOG.md) for documented AI-assisted logic fixes.
