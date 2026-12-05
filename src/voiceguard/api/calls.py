import uuid

from fastapi import APIRouter, HTTPException, Request, Response, status

from voiceguard.auditing.service import (
    CallNotFoundError,
    PolicyImmutabilityError,
    run_call_audit,
)
from voiceguard.domain.schemas import (
    AuditRequest,
    AuditRunResponse,
    CallIngestRequest,
    CallIngestResponse,
)
from voiceguard.ingestion.service import ingest_call
from voiceguard.policies.engine import UnknownPolicyError

router = APIRouter(prefix="/calls", tags=["calls"])


@router.post(
    "",
    response_model=CallIngestResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_call(
    payload: CallIngestRequest,
    request: Request,
    response: Response,
) -> CallIngestResponse:
    """Ingest, validate, normalize, and idempotently store a voice-agent call."""
    result = await ingest_call(
        request=payload,
        session_factory=request.app.state.db_session_factory,
    )
    if not result.created:
        response.status_code = status.HTTP_200_OK
    return result


@router.post(
    "/{call_id}/audit",
    response_model=AuditRunResponse,
    status_code=status.HTTP_201_CREATED,
)
async def audit_call(
    call_id: uuid.UUID,
    payload: AuditRequest,
    request: Request,
    response: Response,
) -> AuditRunResponse:
    """Run deterministic policy evaluation and invariant verification on an ingested call."""
    try:
        result = await run_call_audit(
            call_id=call_id,
            policy_version=payload.policy_version,
            session_factory=request.app.state.db_session_factory,
        )
    except CallNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except UnknownPolicyError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    except PolicyImmutabilityError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    if not result.created:
        response.status_code = status.HTTP_200_OK
    return result
