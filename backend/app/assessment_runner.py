"""API-independent assessment execution runner.

Coordinates pipeline execution, target normalization, authorization validation,
deterministic finding persistence, and robust status transitions for assessments.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.authorization.contracts import ManualApprovalRecord
from app.authorization.provider import AssessmentGrantProvider
from app.execution.target import normalize_target_url
from app.models import Assessment, TargetApplication, VulnerabilityFindingRecord, utc_now
from app.pipeline import PipelineResult, SecurityPipeline
from app.reconnaissance.contracts import (
    ReconErrorCode,
    ReconnaissanceRequest,
    RequestLimits,
    TransportResponse,
)
from app.reconnaissance.executor import ReconnaissanceExecutor
from app.reconnaissance.transport import FakeReconnaissanceTransport
from app.vulnerability_detection import VulnerabilityDetector
from app.vulnerability_service import ServiceOutcome


@dataclass(frozen=True, slots=True)
class AssessmentExecutionOutcome:
    """Structured summary of an assessment runner execution."""

    assessment_id: int
    status: str  # "completed" | "failed"
    outcome: str
    error_code: str | None
    findings_count: int


class InMemoryApprovalStore:
    """In-memory store for manual approval records."""

    def __init__(self, records: dict[str, ManualApprovalRecord] | None = None) -> None:
        self._records: dict[str, ManualApprovalRecord] = dict(records) if records else {}

    def get(self, approval_id: str) -> ManualApprovalRecord | None:
        return self._records.get(approval_id)

    def set(self, record: ManualApprovalRecord) -> None:
        self._records[record.approval_id] = record

    def revoke(self, approval_id: str, revoked_at: datetime | None = None) -> bool:
        record = self._records.get(approval_id)
        if record is None:
            return False
        self._records[approval_id] = ManualApprovalRecord(
            approval_id=record.approval_id,
            target_application_id=record.target_application_id,
            assessment_id=record.assessment_id,
            approved_scheme=record.approved_scheme,
            approved_hostname=record.approved_hostname,
            approved_port=record.approved_port,
            allowed_path_prefix=record.allowed_path_prefix,
            query_policy=record.query_policy,
            issued_at=record.issued_at,
            expires_at=record.expires_at,
            approval_statement=record.approval_statement,
            audit_reference=record.audit_reference,
            revoked_at=revoked_at or utc_now(),
        )
        return True


class DefaultAddressResolver:
    """Offline address resolver returning safe test IP addresses."""

    def __init__(self, addresses: tuple[str, ...] = ("93.184.216.34",)) -> None:
        self._addresses = addresses

    async def resolve(self, _target: Any) -> tuple[str, ...]:
        return self._addresses


class AssessmentRunner:
    """Orchestrates security assessment execution independently of HTTP endpoints."""

    def __init__(
        self,
        session_factory: sessionmaker[Session] | Callable[[], Session],
        *,
        pipeline: SecurityPipeline | None = None,
        pipeline_factory: Callable[[Session], SecurityPipeline] | None = None,
        approval_id_resolver: Callable[[int, int], str] | None = None,
        approval_store: InMemoryApprovalStore | None = None,
        target_path: str = "/",
        timeout_seconds: float = 30.0,
    ) -> None:
        self._session_factory = session_factory
        self._pipeline = pipeline
        self._pipeline_factory = pipeline_factory
        self._approval_id_resolver = approval_id_resolver or (
            lambda target_id, assessment_id: f"approval_{target_id}_{assessment_id}"
        )
        self.approval_store = approval_store
        self._target_path = target_path
        self._timeout_seconds = timeout_seconds

    @property
    def pipeline(self) -> SecurityPipeline | None:
        return self._pipeline

    def set_pipeline(self, pipeline: SecurityPipeline) -> None:
        self._pipeline = pipeline

    def set_pipeline_factory(
        self, factory: Callable[[Session], SecurityPipeline] | None
    ) -> None:
        self._pipeline_factory = factory

    async def run_assessment(self, assessment_id: int) -> AssessmentExecutionOutcome:
        """Run an assessment through the security pipeline and persist results."""
        with self._session_factory() as session:
            assessment = session.get(Assessment, assessment_id)
            if assessment is None:
                return AssessmentExecutionOutcome(
                    assessment_id=assessment_id,
                    status="failed",
                    outcome="assessment_not_found",
                    error_code="not_found",
                    findings_count=0,
                )

            # Idempotency guard: only assessments currently in "running" state may be processed
            if assessment.status != "running":
                return AssessmentExecutionOutcome(
                    assessment_id=assessment_id,
                    status=assessment.status,
                    outcome=assessment.outcome or "already_processed",
                    error_code=assessment.error_code,
                    findings_count=0,
                )

            target = session.get(TargetApplication, assessment.target_application_id)
            if target is None:
                assessment.status = "failed"
                assessment.outcome = ServiceOutcome.EXECUTION_FAILED.value
                assessment.error_code = ReconErrorCode.INVALID_REQUEST.value
                assessment.completed_at = utc_now()
                session.commit()
                return AssessmentExecutionOutcome(
                    assessment_id=assessment_id,
                    status="failed",
                    outcome=ServiceOutcome.EXECUTION_FAILED.value,
                    error_code=ReconErrorCode.INVALID_REQUEST.value,
                    findings_count=0,
                )

            pipeline = (
                self._pipeline_factory(session)
                if self._pipeline_factory is not None
                else self._pipeline
            )

            if pipeline is None:
                assessment.status = "failed"
                assessment.outcome = ServiceOutcome.EXECUTION_FAILED.value
                assessment.error_code = ReconErrorCode.INTERNAL_ERROR.value
                assessment.completed_at = utc_now()
                session.commit()
                return AssessmentExecutionOutcome(
                    assessment_id=assessment_id,
                    status="failed",
                    outcome=ServiceOutcome.EXECUTION_FAILED.value,
                    error_code=ReconErrorCode.INTERNAL_ERROR.value,
                    findings_count=0,
                )


            # Build normalized reconnaissance request
            try:
                normalized_target = normalize_target_url(target.base_url)
                approval_id = self._approval_id_resolver(target.id, assessment.id)
                recon_request = ReconnaissanceRequest(
                    assessment_id=assessment.id,
                    target_id=target.id,
                    target=normalized_target,
                    approval_id=approval_id,
                    timeout_seconds=self._timeout_seconds,
                    limits=RequestLimits(),
                    correlation_id=f"assess_{assessment.id}",
                )
            except Exception:
                assessment.status = "failed"
                assessment.outcome = ServiceOutcome.INVALID_INPUT.value
                assessment.error_code = ReconErrorCode.INVALID_REQUEST.value
                assessment.completed_at = utc_now()
                session.commit()
                return AssessmentExecutionOutcome(
                    assessment_id=assessment_id,
                    status="failed",
                    outcome=ServiceOutcome.INVALID_INPUT.value,
                    error_code=ReconErrorCode.INVALID_REQUEST.value,
                    findings_count=0,
                )

        # Execute pipeline outside of DB session
        try:
            pipeline_result = await pipeline.run(
                recon_request, target_path=self._target_path
            )
        except Exception:
            pipeline_result = None

        # Persist results and transition state atomically
        with self._session_factory() as session:
            try:
                assessment = session.get(Assessment, assessment_id)
                if assessment is None or assessment.status != "running":
                    session.rollback()
                    return AssessmentExecutionOutcome(
                        assessment_id=assessment_id,
                        status="failed" if assessment is None else assessment.status,
                        outcome="invalid_state",
                        error_code="invalid_state",
                        findings_count=0,
                    )

                if pipeline_result is None:
                    assessment.status = "failed"
                    assessment.outcome = ServiceOutcome.EXECUTION_FAILED.value
                    assessment.error_code = ReconErrorCode.INTERNAL_ERROR.value
                    assessment.completed_at = utc_now()
                    session.commit()
                    return AssessmentExecutionOutcome(
                        assessment_id=assessment_id,
                        status="failed",
                        outcome=ServiceOutcome.EXECUTION_FAILED.value,
                        error_code=ReconErrorCode.INTERNAL_ERROR.value,
                        findings_count=0,
                    )

                outcome = pipeline_result.outcome
                error_code = pipeline_result.error_code

                # Map outcome to status:
                # Findings detected, analysis complete, insufficient evidence => completed
                # Execution failed, execution timed out, invalid input => failed
                if outcome in {
                    ServiceOutcome.FINDINGS_DETECTED,
                    ServiceOutcome.ANALYSIS_COMPLETE,
                    ServiceOutcome.INSUFFICIENT_EVIDENCE,
                }:
                    terminal_status = "completed"
                else:
                    terminal_status = "failed"

                assessment.status = terminal_status
                assessment.outcome = (
                    outcome.value if hasattr(outcome, "value") else str(outcome)
                )
                assessment.error_code = error_code
                assessment.completed_at = utc_now()

                findings_persisted = 0
                for f in pipeline_result.findings:
                    # Deduplicate with existing records on (assessment_id, finding_id, target_path)
                    existing = session.scalar(
                        select(VulnerabilityFindingRecord).where(
                            VulnerabilityFindingRecord.assessment_id == assessment.id,
                            VulnerabilityFindingRecord.finding_id == f.finding_id,
                            VulnerabilityFindingRecord.target_path == self._target_path,
                        )
                    )
                    if existing is None:
                        record = VulnerabilityFindingRecord(
                            assessment_id=assessment.id,
                            finding_id=f.finding_id,
                            rule_id=f.rule_id,
                            target_path=self._target_path,
                            affected_component=f.affected_component,
                            status=f.status.value
                            if hasattr(f.status, "value")
                            else str(f.status),
                            confidence=f.confidence.value
                            if hasattr(f.confidence, "value")
                            else str(f.confidence),
                            title=f.title,
                            category=f.category,
                            remediation_reference=f.remediation_reference,
                            evidence=json.dumps(dict(f.evidence)) if f.evidence else None,
                            created_at=f.created_at or utc_now(),
                        )
                        session.add(record)
                        findings_persisted += 1

                session.commit()
                return AssessmentExecutionOutcome(
                    assessment_id=assessment_id,
                    status=terminal_status,
                    outcome=assessment.outcome,
                    error_code=error_code,
                    findings_count=findings_persisted,
                )
            except Exception:
                session.rollback()
                # Ensure assessment is marked failed on persistence failure
                try:
                    with self._session_factory() as error_session:
                        a = error_session.get(Assessment, assessment_id)
                        if a is not None and a.status == "running":
                            a.status = "failed"
                            a.outcome = ServiceOutcome.EXECUTION_FAILED.value
                            a.error_code = ReconErrorCode.INTERNAL_ERROR.value
                            a.completed_at = utc_now()
                            error_session.commit()
                except Exception:
                    pass
                raise


def create_default_assessment_runner(
    session_factory: sessionmaker[Session] | Callable[[], Session] | None = None,
    *,
    approval_store: InMemoryApprovalStore | None = None,
    transport_response: TransportResponse | None = None,
    target_path: str = "/",
    timeout_seconds: float = 30.0,
) -> AssessmentRunner:
    """Factory creating a fully wired AssessmentRunner with standard offline pipeline."""
    if session_factory is None:
        from app.database import SessionLocal

        session_factory = SessionLocal

    store = approval_store or InMemoryApprovalStore()
    resolver = DefaultAddressResolver()
    default_response = transport_response or TransportResponse(
        status_code=200,
        content_type="text/html; charset=utf-8",
        headers={
            "content-type": "text/html; charset=utf-8",
            "strict-transport-security": "max-age=31536000; includeSubDomains",
        },
        bytes_received=512,
    )
    transport = FakeReconnaissanceTransport(response=default_response)
    detector = VulnerabilityDetector()

    def pipeline_factory(session: Session) -> SecurityPipeline:
        grant_provider = AssessmentGrantProvider(session, store)
        executor = ReconnaissanceExecutor(
            transport,
            grant_provider=grant_provider,
            resolver=resolver,
        )
        return SecurityPipeline(executor, detector=detector)

    return AssessmentRunner(
        session_factory=session_factory,
        pipeline_factory=pipeline_factory,
        approval_store=store,
        target_path=target_path,
        timeout_seconds=timeout_seconds,
    )
