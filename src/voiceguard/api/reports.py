import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from voiceguard.domain.enums import AuditStatus, FindingSeverity, Severity
from voiceguard.domain.schemas import (
    AuditHistoryItem,
    AuditHistoryResponse,
    AuditRunResponse,
    FindingResponse,
    InvariantCheckResponse,
    ReportSummaryResponse,
)
from voiceguard.storage.models import AuditRun, CallRecord, Finding

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/summary", response_model=ReportSummaryResponse)
async def get_report_summary(request: Request) -> ReportSummaryResponse:
    """Return aggregated call, audit, and finding metrics from PostgreSQL."""
    session_factory = request.app.state.db_session_factory
    async with session_factory() as session:
        total_calls = await session.scalar(select(func.count(CallRecord.id))) or 0
        total_audits = await session.scalar(select(func.count(AuditRun.id))) or 0
        llm_used_count = (
            await session.scalar(
                select(func.count(AuditRun.id)).where(AuditRun.llm_used.is_(True))
            )
            or 0
        )

        status_rows = (
            await session.execute(
                select(AuditRun.status, func.count(AuditRun.id)).group_by(AuditRun.status)
            )
        ).all()
        status_counts = {s.value: 0 for s in AuditStatus}
        for st, cnt in status_rows:
            status_counts[st.value] = cnt

        sev_rows = (
            await session.execute(
                select(Finding.severity, func.count(Finding.id)).group_by(Finding.severity)
            )
        ).all()
        sev_counts = {s.value: 0 for s in FindingSeverity}
        for sev, cnt in sev_rows:
            sev_counts[sev.value] = cnt

    return ReportSummaryResponse(
        total_calls=total_calls,
        total_audit_runs=total_audits,
        status_counts=status_counts,
        finding_severity_counts=sev_counts,
        llm_used_count=llm_used_count,
    )


@router.get("/audits", response_model=AuditHistoryResponse)
async def list_audits(
    request: Request,
    audit_status: Annotated[AuditStatus | None, Query(alias="status")] = None,
    severity: Annotated[Severity | None, Query()] = None,
    agent_id: Annotated[str | None, Query(max_length=128)] = None,
    started_from: Annotated[datetime | None, Query()] = None,
    started_to: Annotated[datetime | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AuditHistoryResponse:
    """Return paginated audit history without exposing raw transcript text."""
    if started_from and started_to and started_from > started_to:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="started_from must be earlier than or equal to started_to.",
        )

    filters = []
    if audit_status is not None:
        filters.append(AuditRun.status == audit_status)
    if severity is not None:
        filters.append(AuditRun.overall_severity == severity)
    if agent_id is not None:
        filters.append(CallRecord.agent_id == agent_id)
    if started_from is not None:
        filters.append(AuditRun.created_at >= started_from)
    if started_to is not None:
        filters.append(AuditRun.created_at <= started_to)

    session_factory = request.app.state.db_session_factory
    async with session_factory() as session:
        count_stmt = (
            select(func.count(AuditRun.id))
            .join(CallRecord, AuditRun.call_id == CallRecord.id)
            .where(*filters)
        )
        total = await session.scalar(count_stmt) or 0

        rows = (
            await session.execute(
                select(AuditRun, CallRecord.external_call_id, CallRecord.agent_id)
                .join(CallRecord, AuditRun.call_id == CallRecord.id)
                .where(*filters)
                .order_by(AuditRun.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
        ).all()

    items = [
        AuditHistoryItem(
            audit_run_id=audit.id,
            call_id=audit.call_id,
            external_call_id=ext_id,
            agent_id=ag_id,
            policy_version=audit.policy_version,
            status=audit.status,
            overall_severity=audit.overall_severity,
            processing_time_ms=audit.processing_time_ms,
            llm_used=audit.llm_used,
            created_at=audit.created_at,
        )
        for audit, ext_id, ag_id in rows
    ]
    return AuditHistoryResponse(total=total, limit=limit, offset=offset, items=items)


@router.get("/audits/{audit_run_id}", response_model=AuditRunResponse)
async def get_audit_detail(audit_run_id: uuid.UUID, request: Request) -> AuditRunResponse:
    """Return full details, findings, and invariant checks for an audit run."""
    session_factory = request.app.state.db_session_factory
    async with session_factory() as session:
        audit = await session.scalar(
            select(AuditRun)
            .options(selectinload(AuditRun.findings), selectinload(AuditRun.invariant_checks))
            .where(AuditRun.id == audit_run_id)
        )
        if audit is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"AuditRun '{audit_run_id}' not found.",
            )

    return AuditRunResponse(
        audit_run_id=audit.id,
        call_id=audit.call_id,
        policy_version=audit.policy_version,
        policy_hash=audit.policy_hash,
        status=audit.status,
        overall_severity=audit.overall_severity,
        processing_time_ms=audit.processing_time_ms,
        llm_used=audit.llm_used,
        findings=[
            FindingResponse(
                id=f.id,
                policy_id=f.policy_id,
                rule_id=f.rule_id,
                severity=f.severity,
                verification_method=f.verification_method,
                finding_status=f.finding_status,
                evidence=f.evidence,
            )
            for f in audit.findings
        ],
        invariant_checks=[
            InvariantCheckResponse(
                id=c.id,
                invariant_name=c.invariant_name,
                passed=c.passed,
                details=c.details,
            )
            for c in audit.invariant_checks
        ],
        created_at=audit.created_at,
        created=False,
    )
