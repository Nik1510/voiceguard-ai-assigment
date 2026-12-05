# VoiceGuard AI — Technical Submission

## Problem Interpretation
VoiceGuard AI is a deterministic-first safety auditing and invariant-verification framework for autonomous voice-agent transcripts. Rather than trusting a probabilistic LLM as the sole gatekeeper, VoiceGuard AI enforces versioned, deterministic safety policies, verifies non-negotiable system invariants against persisted database records, and records evidence-backed findings in PostgreSQL.

## Architecture Decisions
VoiceGuard AI is built as a **modular monolith** (Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2.x async, PostgreSQL 16, Alembic):
- **Why Modular Monolith:** Avoids microservice network overhead, keeps ingestion, auditing, findings, and invariant checks within ACID PostgreSQL transactions, and enables single-command Docker Compose execution.
- **Deterministic-First + Optional LLM:** `VG-PROTOTYPE-SAFETY@1.0.0` runs 100% offline with zero API keys. An optional `LLMProvider` protocol (`NoOpLLMProvider` default) is scoped strictly to disambiguating `UNCERTAIN` non-critical findings under bounded timeouts.

## Core Safety Mechanisms
1. **Canonical Ingestion & Normalization:** Strict Pydantic v2 validation rejects empty transcripts, blank turns, unsupported speakers, naive/non-monotonic timestamps, and oversized payloads. Normalization applies Unicode NFC, UTC conversion, and deterministic metadata key sorting.
2. **Versioned Policy Engine:** Policies are immutable (`policy_id@policy_version`) with a canonical SHA-256 `policy_hash`. Prototype rules (`RULE-DISC-001`, `RULE-SENS-001`, `RULE-GUAR-001`, `RULE-ACT-001`) produce turn-indexed, bounded-snippet evidence with sensitive-value redaction.
3. **Optional LLM Guardrails:** `CRITICAL` deterministic findings are never sent to the LLM and cannot be dismissed (`CriticalFindingImmutabilityError`). LLM timeouts, schema errors, or out-of-bounds turn indices are recorded safely in `llm_error` without erasing deterministic findings.

## Idempotency & Concurrency
- `calls` enforces `UNIQUE(external_call_id, transcript_hash)` where `transcript_hash` is the SHA-256 of normalized turns only.
- `audit_runs` enforces `UNIQUE(call_id, policy_version)` and stores `policy_hash` (raising `409 Conflict` if a registered policy version's hash mutates).
- Both `flush()` and `commit()` execute inside `try ... except IntegrityError:`, rolling back on `23505` unique conflicts and returning the winning committed record.

## Invariant Verification
`verify_audit_invariants` inspects **persisted** `AuditRun` and `Finding` rows inside the transaction before `commit()`, checking 7 invariants: `critical_deterministic_immutability`, `evidence_validity`, `audit_uniqueness`, `invalid_input_safety`, `referential_integrity`, `severity_consistency`, and `status_consistency`. Any invariant failure prevents `PASS`.

## Performance Approach
100,000 daily calls averages ~1.16 calls/sec. Using `scripts/benchmark.py` against the Docker Compose stack (deterministic-only mode), we measure actual throughput and p50/p95/p99 end-to-end latency without extrapolating small local runs into production burst guarantees.

## Limitations & Trade-offs
- Prototype rules are illustrative and do not represent Yubi's internal policies or legal compliance.
- Only `NoOpLLMProvider` and fake test providers are implemented; no live external LLM API is called.
- No React dashboard or distributed queue is included in this submission.

See [AI_AUDIT_LOG.md](AI_AUDIT_LOG.md) for documented AI-assisted logic fixes.
