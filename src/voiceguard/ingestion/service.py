import structlog
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from voiceguard.domain.schemas import CallIngestRequest, CallIngestResponse
from voiceguard.ingestion.hashing import compute_transcript_hash
from voiceguard.ingestion.normalizer import normalize_call
from voiceguard.storage.models import CallRecord

logger = structlog.get_logger(__name__)

_UNIQUE_CALL_CONSTRAINT = "uq_calls_external_id_hash"


def _is_duplicate_call_conflict(exc: IntegrityError) -> bool:
    orig = exc.orig
    pgcode = getattr(orig, "pgcode", None) or getattr(orig, "sqlstate", None)
    return pgcode == "23505" and _UNIQUE_CALL_CONSTRAINT in str(orig)


async def ingest_call(
    request: CallIngestRequest,
    session_factory: async_sessionmaker[AsyncSession],
) -> CallIngestResponse:
    """Validate, normalize, hash, and idempotently persist a call transcript."""
    normalized = normalize_call(request)
    transcript_hash = compute_transcript_hash(normalized)

    async with session_factory() as session:
        record = CallRecord(
            external_call_id=normalized.external_call_id,
            transcript_hash=transcript_hash,
            agent_id=normalized.agent_id,
            customer_id=normalized.customer_id,
            started_at=normalized.started_at,
            normalized_turns=normalized.turns_as_dicts(),
            call_metadata=normalized.metadata,
        )
        session.add(record)
        try:
            await session.commit()
            await session.refresh(record)
            logger.info(
                "call_ingested",
                call_id=str(record.id),
                external_call_id=record.external_call_id,
                transcript_hash=transcript_hash,
                created=True,
            )
            return CallIngestResponse(
                call_id=record.id,
                external_call_id=record.external_call_id,
                transcript_hash=transcript_hash,
                created=True,
                message="Call ingested successfully.",
            )
        except IntegrityError as exc:
            await session.rollback()
            if not _is_duplicate_call_conflict(exc):
                raise

            existing = await session.scalar(
                select(CallRecord).where(
                    CallRecord.external_call_id == normalized.external_call_id,
                    CallRecord.transcript_hash == transcript_hash,
                )
            )
            if existing is None:
                raise

            logger.info(
                "call_duplicate_replayed",
                call_id=str(existing.id),
                external_call_id=existing.external_call_id,
                transcript_hash=transcript_hash,
                created=False,
            )
            return CallIngestResponse(
                call_id=existing.id,
                external_call_id=existing.external_call_id,
                transcript_hash=transcript_hash,
                created=False,
                message="Duplicate call submission; returning existing call record.",
            )
