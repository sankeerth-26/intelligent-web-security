"""API-independent assessment execution runner.

Coordinates pipeline execution, target normalization, authorization validation,
deterministic finding persistence, and robust status transitions for assessments.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

import httpx
from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from app.authorization.contracts import ManualApprovalRecord
from app.authorization.provider import AssessmentGrantProvider
from app.execution.target import normalize_target_url
from app.execution_mode import ExecutionMode
from app.lab import LabAuthorizationRegistry, LabAuthorizationSession, LabOrigin
from app.lab_profile import DEFAULT_LAB_PROFILE, LAB_PROFILES
from app.models import Assessment, TargetApplication, VulnerabilityFindingRecord, utc_now
from app.pipeline import PipelineResult, SecurityPipeline
from app.reconnaissance.contracts import (
    ReconErrorCode,
    ReconnaissanceRequest,
    RequestLimits,
    TransportResponse,
)
from app.reconnaissance.browser_transport import BrowserXssProbe, XssDriver
from app.reconnaissance.executor import ReconnaissanceExecutor
from app.reconnaissance.lab_executor import LabReconnaissanceExecutor
from app.reconnaissance.lab_transport import LabHttpTransport
from app.reconnaissance.transport import FakeReconnaissanceTransport
from app.simulation import DEMO_SCENARIOS, SYNTHETIC_SCENARIOS, SimulationApprovalIssuer
from app.vulnerability_detection import (
    DEFAULT_RULES,
    SIMULATION_RULES,
    LabSqli001Rule,
    LabXss001Rule,
    VulnerabilityDetector,
)
from app.vulnerability_service import ServiceOutcome


# Stored when a run ended without recording a result, e.g. on a backend restart.
INTERRUPTED_ERROR_CODE = "interrupted"


def recover_interrupted_assessments(
    session_factory: sessionmaker[Session] | Callable[[], Session],
) -> int:
    """Fail assessments left in "running" by a previous process.

    Call this only at startup, before any run is dispatched. Runs execute inside
    the single supported worker, so a row still marked "running" at that point
    has no process that could finish it.
    """
    with session_factory() as session:
        result = session.execute(
            update(Assessment)
            .where(Assessment.status == "running")
            .values(
                status="failed",
                outcome=ServiceOutcome.EXECUTION_FAILED.value,
                error_code=INTERRUPTED_ERROR_CODE,
                completed_at=utc_now(),
            )
        )
        session.commit()
        return result.rowcount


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
        simulation_issuer: SimulationApprovalIssuer | None = None,
        target_path: str | None = None,
        timeout_seconds: float = 30.0,
        lab_registry: LabAuthorizationRegistry | None = None,
        lab_transport: LabHttpTransport | None = None,
        lab_browser_probe: BrowserXssProbe | None = None,
    ) -> None:
        if (lab_registry is None) != (lab_transport is None):
            raise ValueError("Lab mode needs both a registry and a transport.")
        self.lab_registry = lab_registry
        self._lab_transport = lab_transport
        self._lab_browser_probe = lab_browser_probe
        self._session_factory = session_factory
        self._pipeline = pipeline
        self._pipeline_factory = pipeline_factory
        self._approval_id_resolver = approval_id_resolver or (
            lambda target_id, assessment_id: f"approval_{target_id}_{assessment_id}"
        )
        self.approval_store = approval_store
        self._simulation_issuer = simulation_issuer
        self._target_path = target_path
        self._timeout_seconds = timeout_seconds

    @property
    def simulation_mode(self) -> bool:
        return self._simulation_issuer is not None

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
        lab = self.lab_registry
        lab_session = lab.begin(assessment_id) if lab is not None else None
        try:
            return await self._run_assessment(assessment_id, lab_session)
        finally:
            # Whatever happened, no further lab request may follow.
            if lab is not None:
                lab.revoke(assessment_id)
            # Frees the lab, unless a connection may still be open.
            if lab_session is not None:
                lab.finish(lab_session)

    def _lab_pipeline(
        self, session: Session, lab_session: LabAuthorizationSession
    ) -> SecurityPipeline:
        # A fresh per-run marker ties any browser-confirmed execution to this run.
        run_marker = secrets.token_hex(16)
        executor = LabReconnaissanceExecutor(
            self._lab_transport,
            lab_session,
            grant_provider=AssessmentGrantProvider(session, self.lab_registry),
            browser=self._lab_browser_probe,
            run_marker=run_marker,
        )
        # Never SIMULATION_RULES: those SQL injection and XSS rules read synthetic pages.
        rules = DEFAULT_RULES
        if lab_session.profile.sql_injection is not None:
            rules = (*rules, LabSqli001Rule(executor.sql_observation))
        if lab_session.profile.browser_xss is not None:
            rules = (*rules, LabXss001Rule(executor.xss_observation))
        return SecurityPipeline(executor, detector=VulnerabilityDetector(rules))

    async def _run_assessment(
        self, assessment_id: int, lab_session: LabAuthorizationSession | None
    ) -> AssessmentExecutionOutcome:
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

            if assessment.execution_mode != ExecutionMode.SIMULATED:
                if lab_session is None:
                    # Never continue with synthetic data instead.
                    assessment.status = "failed"
                    assessment.outcome = ServiceOutcome.EXECUTION_FAILED.value
                    assessment.error_code = ReconErrorCode.AUTHORIZATION_DENIED.value
                    assessment.completed_at = utc_now()
                    session.commit()
                    return AssessmentExecutionOutcome(
                        assessment_id=assessment_id,
                        status="failed",
                        outcome=ServiceOutcome.EXECUTION_FAILED.value,
                        error_code=ReconErrorCode.AUTHORIZATION_DENIED.value,
                        findings_count=0,
                    )
                pipeline = self._lab_pipeline(session, lab_session)
            else:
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
                approval_id = (
                    lab_session.session_id
                    if lab_session is not None
                    else self._approval_id_resolver(target.id, assessment.id)
                )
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

            # Findings record the path that was assessed
            target_path = self._target_path or normalized_target.path
            target_id = target.id

        # Execute pipeline outside of DB session
        simulation_approved = False
        try:
            if self._simulation_issuer is not None and lab_session is None:
                simulation_approved = self._simulation_issuer.issue(
                    normalized_target,
                    target_id=target_id,
                    assessment_id=assessment_id,
                    approval_id=approval_id,
                )
            pipeline_result = await pipeline.run(
                recon_request, target_path=target_path
            )
        except Exception:
            pipeline_result = None
        finally:
            if simulation_approved:
                self._simulation_issuer.revoke(approval_id)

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

                outcome_value = (
                    outcome.value if hasattr(outcome, "value") else str(outcome)
                )
                reconnaissance = pipeline_result.reconnaissance
                target_version = (
                    reconnaissance.target_version
                    if lab_session is not None and reconnaissance is not None
                    else None
                )
                finished_at = utc_now()
                # Claim the row and check its state in one statement. Otherwise a
                # manual /fail that commits after the check above is overwritten.
                claimed = session.execute(
                    update(Assessment)
                    .where(
                        Assessment.id == assessment_id,
                        Assessment.status == "running",
                    )
                    .values(
                        status=terminal_status,
                        outcome=outcome_value,
                        error_code=error_code,
                        completed_at=finished_at,
                        target_version=target_version,
                    )
                    .execution_options(synchronize_session=False)
                )
                if claimed.rowcount != 1:
                    session.rollback()
                    current = session.get(
                        Assessment, assessment_id, populate_existing=True
                    )
                    return AssessmentExecutionOutcome(
                        assessment_id=assessment_id,
                        status="failed" if current is None else current.status,
                        outcome="invalid_state",
                        error_code="invalid_state",
                        findings_count=0,
                    )

                findings_persisted = 0
                for f in pipeline_result.findings:
                    # Deduplicate with existing records on (assessment_id, finding_id, target_path)
                    existing = session.scalar(
                        select(VulnerabilityFindingRecord).where(
                            VulnerabilityFindingRecord.assessment_id == assessment.id,
                            VulnerabilityFindingRecord.finding_id == f.finding_id,
                            VulnerabilityFindingRecord.target_path == target_path,
                        )
                    )
                    if existing is None:
                        record = VulnerabilityFindingRecord(
                            assessment_id=assessment.id,
                            finding_id=f.finding_id,
                            rule_id=f.rule_id,
                            target_path=target_path,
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
                            # The detector uses a fixed placeholder time so
                            # that its output stays deterministic.
                            created_at=finished_at,
                        )
                        session.add(record)
                        findings_persisted += 1

                session.commit()
                return AssessmentExecutionOutcome(
                    assessment_id=assessment_id,
                    status=terminal_status,
                    outcome=outcome_value,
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
    target_path: str | None = None,
    timeout_seconds: float = 30.0,
    simulation_mode: bool = False,
    lab_target_origin: str | None = None,
    lab_profile: str = DEFAULT_LAB_PROFILE,
    lab_http_transport: httpx.AsyncBaseTransport | None = None,
    lab_browser_driver: XssDriver | None = None,
) -> AssessmentRunner:
    """Factory creating a fully wired AssessmentRunner with standard offline pipeline.

    This is the only place that enables simulation approvals, and it always
    pairs them with FakeReconnaissanceTransport. Lab support is added only when an
    origin is configured. ``lab_http_transport`` replaces the network in tests.
    """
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
    transport = FakeReconnaissanceTransport(
        response=default_response,
        scenarios=(
            {s.hostname: s.result for s in (*SYNTHETIC_SCENARIOS, *DEMO_SCENARIOS)}
            if simulation_mode
            else None
        ),
        probe_fixtures=(
            {
                s.hostname: s.probes
                for s in (*SYNTHETIC_SCENARIOS, *DEMO_SCENARIOS)
                if s.probes is not None
            }
            if simulation_mode
            else None
        ),
    )
    detector = VulnerabilityDetector(SIMULATION_RULES if simulation_mode else None)

    def pipeline_factory(session: Session) -> SecurityPipeline:
        grant_provider = AssessmentGrantProvider(session, store)
        executor = ReconnaissanceExecutor(
            transport,
            grant_provider=grant_provider,
            resolver=resolver,
        )
        return SecurityPipeline(executor, detector=detector)

    lab_registry = lab_transport = lab_browser_probe = None
    if lab_target_origin is not None:
        origin = LabOrigin.parse(lab_target_origin)
        lab_registry = LabAuthorizationRegistry(
            origin, LAB_PROFILES[lab_profile], session_factory
        )
        lab_transport = LabHttpTransport(origin, http_transport=lab_http_transport)
        # The browser probe is always wired when the lab is enabled; it imports
        # Playwright lazily and refuses cleanly if the browser runtime is absent.
        lab_browser_probe = BrowserXssProbe(driver=lab_browser_driver)

    return AssessmentRunner(
        session_factory=session_factory,
        pipeline_factory=pipeline_factory,
        approval_store=store,
        simulation_issuer=(
            SimulationApprovalIssuer(store) if simulation_mode else None
        ),
        target_path=target_path,
        timeout_seconds=timeout_seconds,
        lab_registry=lab_registry,
        lab_transport=lab_transport,
        lab_browser_probe=lab_browser_probe,
    )
