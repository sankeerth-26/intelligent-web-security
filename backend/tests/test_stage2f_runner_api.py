"""Stage 2F assessment runner and API integration tests.

Tests the API-independent AssessmentRunner, background dispatching via FastAPI,
findings database persistence, composite uniqueness, transaction rollback on failure,
lifecycle status transitions, and assessment-scoped findings retrieval.

All tests are strictly offline, deterministic, and use local test doubles.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
import http.client
import socket
from typing import Any, Callable
from unittest.mock import MagicMock, patch
import urllib.request

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.assessment_runner import (
    AssessmentExecutionOutcome,
    AssessmentRunner,
    InMemoryApprovalStore,
    create_default_assessment_runner,
)
from app.authorization.contracts import (
    DerivedAssessmentGrant,
    ManualApprovalRecord,
    QueryPolicy,
)
from app.authorization.provider import AssessmentGrantProvider
from app.database import Base, enable_sqlite_foreign_keys, get_db
from app.execution.contracts import ExecutionStatus
from app.execution.target import normalize_target_url
from app.main import app, get_assessment_runner
from app.models import (
    Assessment,
    TargetApplication,
    VulnerabilityFindingRecord,
    utc_now,
)
from app.pipeline import PipelineResult, SecurityPipeline
from app.reconnaissance.contracts import (
    ALLOWED_METADATA_HEADERS,
    ReconErrorCode,
    ReconnaissanceRequest,
    ReconnaissanceResult,
    RequestLimits,
    TransportResponse,
)
from app.reconnaissance.executor import ReconnaissanceExecutor
from app.reconnaissance.transport import FakeReconnaissanceTransport
from app.vulnerability_detection import (
    FindingConfidence,
    FindingStatus,
    VulnerabilityDetector,
    VulnerabilityFinding,
    WebHeader001Rule,
    WebHeader002Rule,
    WebTransport001Rule,
)
from app.vulnerability_service import ServiceOutcome


# ---------------------------------------------------------------------------
# Test doubles and fixtures
# ---------------------------------------------------------------------------


class _MemoryApprovalStore:
    def __init__(self, records: dict[str, ManualApprovalRecord] | None = None) -> None:
        self.records: dict[str, ManualApprovalRecord] = dict(records) if records else {}

    def get(self, approval_id: str) -> ManualApprovalRecord | None:
        return self.records.get(approval_id)

    def set(self, record: ManualApprovalRecord) -> None:
        self.records[record.approval_id] = record


class _FakeAddressResolver:
    def __init__(self, addresses: tuple[str, ...] = ("93.184.216.34",)) -> None:
        self.addresses = addresses

    async def resolve(self, _target):
        return self.addresses


def _create_approval(
    target_id: int,
    assessment_id: int,
    base_url: str,
    approval_id: str,
    *,
    allowed_path_prefix: str = "/",
    expired: bool = False,
) -> ManualApprovalRecord:
    target = normalize_target_url(base_url)
    now = datetime.now(timezone.utc)
    if expired:
        issued_at = now - timedelta(hours=2)
        expires_at = now - timedelta(hours=1)
    else:
        issued_at = now - timedelta(minutes=5)
        expires_at = now + timedelta(hours=1)

    return ManualApprovalRecord(
        approval_id=approval_id,
        target_application_id=target_id,
        assessment_id=assessment_id,
        approved_scheme=target.scheme,
        approved_hostname=target.hostname,
        approved_port=target.effective_port,
        allowed_path_prefix=allowed_path_prefix,
        query_policy=QueryPolicy.DENY_NON_EMPTY,
        issued_at=issued_at,
        expires_at=expires_at,
        audit_reference="AUDIT-2F-TEST",
        approval_statement="Approved for Stage 2F automated integration testing",
    )


def _setup_pipeline_factory(
    approval_store: _MemoryApprovalStore,
    *,
    transport_response: TransportResponse | None = None,
    transport_error: Exception | None = None,
    detector: VulnerabilityDetector | None = None,
    recon_result_override: ReconnaissanceResult | None = None,
) -> Callable[[Session], SecurityPipeline]:
    default_response = TransportResponse(
        status_code=200,
        content_type="text/html; charset=utf-8",
        headers={
            "content-type": "text/html; charset=utf-8",
            "strict-transport-security": "max-age=31536000; includeSubDomains",
        },
        bytes_received=512,
    )
    resp = transport_response or default_response

    def _factory(session: Session) -> SecurityPipeline:
        grant_provider = AssessmentGrantProvider(session, approval_store)
        resolver = _FakeAddressResolver()
        if transport_error is not None:
            transport = FakeReconnaissanceTransport(error=transport_error)
        else:
            transport = FakeReconnaissanceTransport(response=resp)

        executor = ReconnaissanceExecutor(
            transport,
            grant_provider=grant_provider,
            resolver=resolver,
        )
        if recon_result_override is not None:
            async def _fake_run(_req):
                return recon_result_override
            executor.run = _fake_run

        return SecurityPipeline(executor, detector=detector)

    return _factory



@pytest.fixture
def test_db(tmp_path):
    """Isolated SQLite database with foreign keys enabled."""
    db_path = tmp_path / "stage2f_test.db"
    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    event.listen(engine, "connect", enable_sqlite_foreign_keys)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    try:
        yield engine, session_factory
    finally:
        engine.dispose()


@pytest.fixture
def offline_guard():
    """Ensure tests run strictly offline with no network connections."""
    def _blocked(*_args, **_kwargs):
        raise AssertionError("Network socket connection attempted during offline test!")

    with patch("socket.create_connection", side_effect=_blocked), \
         patch("urllib.request.urlopen", side_effect=_blocked), \
         patch("http.client.HTTPConnection", side_effect=_blocked):
        yield


# ---------------------------------------------------------------------------
# AssessmentRunner Unit & Lifecycle Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_runner_findings_detected_lifecycle(test_db, offline_guard):
    """Pipeline detects missing security headers -> assessment completed with findings."""
    _, session_factory = test_db
    approval_store = _MemoryApprovalStore()

    with session_factory() as session:
        target = TargetApplication(name="Vuln Target", base_url="https://vuln.test/app")
        session.add(target)
        session.commit()

        assessment = Assessment(target_application_id=target.id, status="running")
        session.add(assessment)
        session.commit()
        session.refresh(target)
        session.refresh(assessment)
        target_id, assessment_id = target.id, assessment.id

    approval_id = f"approval_{target_id}_{assessment_id}"
    approval_store.set(
        _create_approval(target_id, assessment_id, "https://vuln.test/app", approval_id)
    )

    factory = _setup_pipeline_factory(
        approval_store,
        transport_response=TransportResponse(
            status_code=200,
            content_type="text/html; charset=utf-8",
            headers={"content-type": "text/html; charset=utf-8"},
            bytes_received=256,
        ),
    )

    runner = AssessmentRunner(
        session_factory,
        pipeline_factory=factory,
        target_path="/app",
    )

    outcome = await runner.run_assessment(assessment_id)

    assert outcome.status == "completed"
    assert outcome.outcome == ServiceOutcome.FINDINGS_DETECTED.value
    assert outcome.error_code is None
    assert outcome.findings_count > 0

    with session_factory() as session:
        refreshed = session.get(Assessment, assessment_id)
        assert refreshed.status == "completed"
        assert refreshed.outcome == ServiceOutcome.FINDINGS_DETECTED.value
        assert refreshed.error_code is None
        assert refreshed.completed_at is not None

        findings = session.scalars(
            select(VulnerabilityFindingRecord)
            .where(VulnerabilityFindingRecord.assessment_id == assessment_id)
            .order_by(VulnerabilityFindingRecord.id)
        ).all()

        assert len(findings) == outcome.findings_count
        assert any(f.rule_id == "WEB-HEADER-001" for f in findings)
        assert any(f.rule_id == "WEB-HEADER-002" for f in findings)
        for f in findings:
            assert f.assessment_id == assessment_id
            assert f.target_path == "/app"
            assert f.created_at is not None


@pytest.mark.asyncio
async def test_runner_clean_analysis_complete_lifecycle(test_db, offline_guard):
    """Pipeline detects no issues -> assessment completed with clean analysis."""
    _, session_factory = test_db
    approval_store = _MemoryApprovalStore()

    with session_factory() as session:
        target = TargetApplication(name="Secure Target", base_url="https://secure.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(target_application_id=target.id, status="running")
        session.add(assessment)
        session.commit()
        target_id, assessment_id = target.id, assessment.id

    approval_id = f"approval_{target_id}_{assessment_id}"
    approval_store.set(
        _create_approval(target_id, assessment_id, "https://secure.test/", approval_id)
    )

    factory = _setup_pipeline_factory(
        approval_store,
        transport_response=TransportResponse(
            status_code=200,
            content_type="text/html; charset=utf-8",
            headers={
                "content-type": "text/html; charset=utf-8",
                "x-content-type-options": "nosniff",
                "content-security-policy": "default-src 'self'",
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "x-frame-options": "DENY",
            },
            bytes_received=256,
        ),
        detector=VulnerabilityDetector(rules=[WebTransport001Rule()]),
    )

    runner = AssessmentRunner(session_factory, pipeline_factory=factory)
    outcome = await runner.run_assessment(assessment_id)

    assert outcome.status == "completed"
    assert outcome.outcome == ServiceOutcome.ANALYSIS_COMPLETE.value
    assert outcome.findings_count == 0

    with session_factory() as session:
        refreshed = session.get(Assessment, assessment_id)
        assert refreshed.status == "completed"
        assert refreshed.outcome == ServiceOutcome.ANALYSIS_COMPLETE.value
        assert refreshed.error_code is None
        assert len(refreshed.findings) == 0


@pytest.mark.asyncio
async def test_runner_insufficient_evidence_lifecycle(test_db, offline_guard):
    """Reconnaissance result missing status code -> assessment completed with insufficient_evidence."""
    _, session_factory = test_db
    approval_store = _MemoryApprovalStore()

    with session_factory() as session:
        target = TargetApplication(name="Partial Target", base_url="https://partial.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(target_application_id=target.id, status="running")
        session.add(assessment)
        session.commit()
        target_id, assessment_id = target.id, assessment.id

    approval_id = f"approval_{target_id}_{assessment_id}"
    approval_store.set(
        _create_approval(target_id, assessment_id, "https://partial.test/", approval_id)
    )

    now = datetime.now(timezone.utc)
    recon_override = ReconnaissanceResult(
        schema_version="1",
        target_scheme="https",
        target_hostname="partial.test",
        target_port=443,
        request_count=1,
        status_code=None,
        content_type=None,
        bytes_received=0,
        selected_headers={},
        warnings=(),
        errors=(),
        execution_id=assessment_id,
        stage_name="recon_metadata",
        stage_version="1",
        execution_status=ExecutionStatus.COMPLETED,
        started_at=now,
        finished_at=now,
        duration_ms=5,
    )

    factory = _setup_pipeline_factory(
        approval_store,
        recon_result_override=recon_override,
    )

    runner = AssessmentRunner(session_factory, pipeline_factory=factory)
    outcome = await runner.run_assessment(assessment_id)

    assert outcome.status == "completed"
    assert outcome.outcome == ServiceOutcome.INSUFFICIENT_EVIDENCE.value
    assert outcome.findings_count == 0

    with session_factory() as session:
        refreshed = session.get(Assessment, assessment_id)
        assert refreshed.status == "completed"
        assert refreshed.outcome == ServiceOutcome.INSUFFICIENT_EVIDENCE.value



@pytest.mark.asyncio
async def test_runner_execution_failed_on_scope_denied(test_db, offline_guard):
    """Unauthorized target produces scope_denied -> assessment fails closed, never completed."""
    _, session_factory = test_db
    approval_store = _MemoryApprovalStore()

    with session_factory() as session:
        target = TargetApplication(name="Unauth Target", base_url="https://unauth.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(target_application_id=target.id, status="running")
        session.add(assessment)
        session.commit()
        target_id, assessment_id = target.id, assessment.id

    # Do not set approval in approval_store -> authorization will fail
    factory = _setup_pipeline_factory(approval_store)

    runner = AssessmentRunner(session_factory, pipeline_factory=factory)
    outcome = await runner.run_assessment(assessment_id)

    assert outcome.status == "failed"
    assert outcome.outcome == ServiceOutcome.EXECUTION_FAILED.value
    assert outcome.error_code in (
        ReconErrorCode.AUTHORIZATION_DENIED.value,
        ReconErrorCode.SCOPE_DENIED.value,
    )

    with session_factory() as session:
        refreshed = session.get(Assessment, assessment_id)
        assert refreshed.status == "failed"
        assert refreshed.outcome == ServiceOutcome.EXECUTION_FAILED.value
        assert refreshed.error_code is not None
        assert len(refreshed.findings) == 0


@pytest.mark.asyncio
async def test_runner_execution_failed_on_transport_error(test_db, offline_guard):
    """Transport failure -> assessment marked failed with transport_error code."""
    _, session_factory = test_db
    approval_store = _MemoryApprovalStore()

    with session_factory() as session:
        target = TargetApplication(name="Down Target", base_url="https://down.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(target_application_id=target.id, status="running")
        session.add(assessment)
        session.commit()
        target_id, assessment_id = target.id, assessment.id

    approval_id = f"approval_{target_id}_{assessment_id}"
    approval_store.set(
        _create_approval(target_id, assessment_id, "https://down.test/", approval_id)
    )

    factory = _setup_pipeline_factory(
        approval_store,
        transport_error=TimeoutError("Connection timed out"),
    )

    runner = AssessmentRunner(session_factory, pipeline_factory=factory)
    outcome = await runner.run_assessment(assessment_id)

    assert outcome.status == "failed"
    assert outcome.outcome == ServiceOutcome.EXECUTION_FAILED.value
    assert outcome.error_code == ReconErrorCode.TRANSPORT_ERROR.value

    with session_factory() as session:
        refreshed = session.get(Assessment, assessment_id)
        assert refreshed.status == "failed"
        assert refreshed.outcome == ServiceOutcome.EXECUTION_FAILED.value
        assert refreshed.error_code == ReconErrorCode.TRANSPORT_ERROR.value


@pytest.mark.asyncio
async def test_runner_idempotency_ignores_non_running_assessments(test_db, offline_guard):
    """Runner refuses to re-execute assessments that are already pending, completed, or failed."""
    _, session_factory = test_db

    with session_factory() as session:
        target = TargetApplication(name="Target", base_url="https://example.test/")
        session.add(target)
        session.commit()

        pending_a = Assessment(target_application_id=target.id, status="pending")
        completed_a = Assessment(target_application_id=target.id, status="completed", outcome="analysis_complete")
        failed_a = Assessment(target_application_id=target.id, status="failed", outcome="execution_failed")
        session.add_all([pending_a, completed_a, failed_a])
        session.commit()
        p_id, c_id, f_id = pending_a.id, completed_a.id, failed_a.id

    runner = AssessmentRunner(session_factory)

    for a_id, expected_status in [(p_id, "pending"), (c_id, "completed"), (f_id, "failed")]:
        res = await runner.run_assessment(a_id)
        assert res.status == expected_status
        assert res.findings_count == 0


@pytest.mark.asyncio
async def test_runner_unregistered_pipeline_fails_gracefully(test_db, offline_guard):
    """When no pipeline is configured, the assessment is transitioned to failed."""
    _, session_factory = test_db

    with session_factory() as session:
        target = TargetApplication(name="Target", base_url="https://example.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(target_application_id=target.id, status="running")
        session.add(assessment)
        session.commit()
        a_id = assessment.id

    runner = AssessmentRunner(session_factory, pipeline=None)
    outcome = await runner.run_assessment(a_id)

    assert outcome.status == "failed"
    assert outcome.error_code == ReconErrorCode.INTERNAL_ERROR.value

    with session_factory() as session:
        refreshed = session.get(Assessment, a_id)
        assert refreshed.status == "failed"
        assert refreshed.outcome == ServiceOutcome.EXECUTION_FAILED.value


@pytest.mark.asyncio
async def test_runner_duplicate_finding_suppression(test_db, offline_guard):
    """Running assessment preserves unique constraint on (assessment_id, finding_id, target_path)."""
    _, session_factory = test_db
    approval_store = _MemoryApprovalStore()

    with session_factory() as session:
        target = TargetApplication(name="Target", base_url="https://dup.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(target_application_id=target.id, status="running")
        session.add(assessment)
        session.commit()
        target_id, assessment_id = target.id, assessment.id

    approval_id = f"approval_{target_id}_{assessment_id}"
    approval_store.set(
        _create_approval(target_id, assessment_id, "https://dup.test/", approval_id)
    )

    factory = _setup_pipeline_factory(
        approval_store,
        transport_response=TransportResponse(
            status_code=200,
            content_type="text/html; charset=utf-8",
            headers={"content-type": "text/html"},
            bytes_received=256,
        ),
    )

    runner = AssessmentRunner(session_factory, pipeline_factory=factory)
    first_outcome = await runner.run_assessment(assessment_id)
    assert first_outcome.status == "completed"
    assert first_outcome.findings_count > 0

    with session_factory() as session:
        f_record = session.scalars(
            select(VulnerabilityFindingRecord).where(
                VulnerabilityFindingRecord.assessment_id == assessment_id
            )
        ).first()

        dup = VulnerabilityFindingRecord(
            assessment_id=f_record.assessment_id,
            finding_id=f_record.finding_id,
            rule_id=f_record.rule_id,
            target_path=f_record.target_path,
            affected_component=f_record.affected_component,
            status=f_record.status,
            confidence=f_record.confidence,
            title="Duplicate",
            category=f_record.category,
            remediation_reference=f_record.remediation_reference,
            created_at=utc_now(),
        )
        session.add(dup)
        with pytest.raises(IntegrityError):
            session.commit()


@pytest.mark.asyncio
async def test_runner_database_failure_triggers_rollback(test_db, offline_guard):
    """Simulated database failure during findings persistence triggers rollback and fails closed."""
    _, session_factory = test_db
    approval_store = _MemoryApprovalStore()

    with session_factory() as session:
        target = TargetApplication(name="Target", base_url="https://rollback.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(target_application_id=target.id, status="running")
        session.add(assessment)
        session.commit()
        target_id, assessment_id = target.id, assessment.id

    approval_id = f"approval_{target_id}_{assessment_id}"
    approval_store.set(
        _create_approval(target_id, assessment_id, "https://rollback.test/", approval_id)
    )

    factory = _setup_pipeline_factory(approval_store)
    runner = AssessmentRunner(session_factory, pipeline_factory=factory)

    original_commit = Session.commit

    commit_count = 0
    def _faulty_commit(self_sess):
        nonlocal commit_count
        commit_count += 1
        if commit_count == 1:
            raise SQLAlchemyError("Simulated write error during persistence")
        original_commit(self_sess)


    with patch.object(Session, "commit", _faulty_commit):
        with pytest.raises(SQLAlchemyError):
            await runner.run_assessment(assessment_id)

    with session_factory() as session:
        refreshed = session.get(Assessment, assessment_id)
        assert refreshed.status == "failed"
        assert len(refreshed.findings) == 0


# ---------------------------------------------------------------------------
# API Integration & Background Execution Tests
# ---------------------------------------------------------------------------


@pytest.fixture
def api_client(tmp_path):
    """Test client for FastAPI app with isolated SQLite database and foreign keys."""
    database_path = tmp_path / "stage2f_api.sqlite"
    test_engine = create_engine(
        f"sqlite:///{database_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    event.listen(test_engine, "connect", enable_sqlite_foreign_keys)
    Base.metadata.create_all(test_engine)
    TestSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)

    def override_get_db() -> Iterator[Session]:
        with TestSession() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client, test_engine, TestSession

    app.dependency_overrides.clear()
    if hasattr(app.state, "assessment_runner"):
        delattr(app.state, "assessment_runner")
    test_engine.dispose()


def test_api_start_assessment_commits_running_and_dispatches_background_runner(
    api_client, offline_guard
):
    """Calling POST /api/assessments/{id}/start commits running state and dispatches runner."""
    client, _, session_factory = api_client
    approval_store = _MemoryApprovalStore()

    target_res = client.post(
        "/api/targets",
        json={"name": "Live Target", "base_url": "https://api-test.test/app"},
    )
    assert target_res.status_code == 201
    target_id = target_res.json()["id"]

    assess_res = client.post(f"/api/targets/{target_id}/assessments")
    assert assess_res.status_code == 201
    assessment_id = assess_res.json()["id"]

    approval_id = f"approval_{target_id}_{assessment_id}"
    approval_store.set(
        _create_approval(
            target_id, assessment_id, "https://api-test.test/app", approval_id
        )
    )

    factory = _setup_pipeline_factory(
        approval_store,
        transport_response=TransportResponse(
            status_code=200,
            content_type="text/html; charset=utf-8",
            headers={"content-type": "text/html"},
            bytes_received=256,
        ),
    )

    runner = AssessmentRunner(session_factory, pipeline_factory=factory, target_path="/app")
    app.state.assessment_runner = runner

    # Start assessment - BackgroundTasks executes runner in TestClient
    start_res = client.post(f"/api/assessments/{assessment_id}/start")
    assert start_res.status_code == 200
    started_data = start_res.json()
    assert started_data["status"] == "running"
    assert started_data["started_at"] is not None

    # After request completes, background task has executed
    retrieved = client.get(f"/api/assessments/{assessment_id}")
    assert retrieved.status_code == 200
    retrieved_data = retrieved.json()
    assert retrieved_data["status"] == "completed"
    assert retrieved_data["outcome"] == ServiceOutcome.FINDINGS_DETECTED.value

    # Findings endpoint returns the persisted findings
    findings_res = client.get(f"/api/assessments/{assessment_id}/findings")
    assert findings_res.status_code == 200
    findings = findings_res.json()
    assert len(findings) > 0
    assert all(f["assessment_id"] == assessment_id for f in findings)
    assert any(f["rule_id"] == "WEB-HEADER-001" for f in findings)


def test_api_get_findings_scoped_to_assessment(api_client, offline_guard):
    """GET /api/assessments/{id}/findings returns only findings for the specified assessment."""
    client, _, session_factory = api_client

    with session_factory() as session:
        target = TargetApplication(name="T1", base_url="https://t1.test/")
        session.add(target)
        session.commit()

        a1 = Assessment(target_application_id=target.id, status="completed")
        a2 = Assessment(target_application_id=target.id, status="completed")
        session.add_all([a1, a2])
        session.commit()

        f1 = VulnerabilityFindingRecord(
            assessment_id=a1.id,
            finding_id="f1-id",
            rule_id="RULE-1",
            target_path="/",
            affected_component="https://t1.test/",
            status="confirmed_observation",
            confidence="high",
            title="Finding 1",
            category="header_security",
            remediation_reference="REM-2C/v1/RULE-1",
            created_at=utc_now(),
        )
        f2 = VulnerabilityFindingRecord(
            assessment_id=a2.id,
            finding_id="f2-id",
            rule_id="RULE-2",
            target_path="/",
            affected_component="https://t1.test/",
            status="confirmed_observation",
            confidence="high",
            title="Finding 2",
            category="header_security",
            remediation_reference="REM-2C/v1/RULE-2",
            created_at=utc_now(),
        )
        session.add_all([f1, f2])
        session.commit()
        a1_id, a2_id = a1.id, a2.id

    res1 = client.get(f"/api/assessments/{a1_id}/findings")
    assert res1.status_code == 200
    data1 = res1.json()
    assert len(data1) == 1
    assert data1[0]["finding_id"] == "f1-id"

    res2 = client.get(f"/api/assessments/{a2_id}/findings")
    assert res2.status_code == 200
    data2 = res2.json()
    assert len(data2) == 1
    assert data2[0]["finding_id"] == "f2-id"


def test_api_get_findings_empty_list_when_none(api_client):
    """Assessment without findings returns empty array []."""
    client, _, session_factory = api_client

    with session_factory() as session:
        target = TargetApplication(name="Target", base_url="https://empty.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(target_application_id=target.id, status="completed")
        session.add(assessment)
        session.commit()
        a_id = assessment.id

    res = client.get(f"/api/assessments/{a_id}/findings")
    assert res.status_code == 200
    assert res.json() == []


def test_api_get_findings_nonexistent_assessment_returns_404(api_client):
    """Requesting findings for a non-existent assessment returns 404."""
    client, _, _ = api_client
    res = client.get("/api/assessments/99999/findings")
    assert res.status_code == 404
    assert res.json() == {"detail": "Assessment not found"}


def test_api_assessment_read_serializes_outcome_and_error_code(api_client):
    """GET /api/assessments/{id} includes outcome and error_code fields."""
    client, _, session_factory = api_client

    with session_factory() as session:
        target = TargetApplication(name="Target", base_url="https://meta.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="failed",
            outcome="execution_failed",
            error_code="transport_error",
        )
        session.add(assessment)
        session.commit()
        a_id = assessment.id

    res = client.get(f"/api/assessments/{a_id}")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "failed"
    assert data["outcome"] == "execution_failed"
    assert data["error_code"] == "transport_error"


# ---------------------------------------------------------------------------
# Stage 2F Review: Application Startup & Authorization Integration Tests
# ---------------------------------------------------------------------------


def test_default_app_lifespan_initializes_runner_and_pipeline():
    """Verify that default application startup instantiates AssessmentRunner and pipeline."""
    if hasattr(app.state, "assessment_runner"):
        delattr(app.state, "assessment_runner")

    with TestClient(app):
        assert hasattr(app.state, "assessment_runner")
        runner = app.state.assessment_runner
        assert isinstance(runner, AssessmentRunner)
        assert runner.approval_store is not None
        assert isinstance(runner.approval_store, InMemoryApprovalStore)
        assert runner._pipeline_factory is not None

    if hasattr(app.state, "assessment_runner"):
        delattr(app.state, "assessment_runner")


def test_start_assessment_rejects_with_503_when_runner_unavailable(tmp_path):
    """When runner is unavailable, POST /api/assessments/{id}/start returns 503 and preserves pending state."""
    database_path = tmp_path / "stage2f_503_test.sqlite"
    test_engine = create_engine(
        f"sqlite:///{database_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    event.listen(test_engine, "connect", enable_sqlite_foreign_keys)
    Base.metadata.create_all(test_engine)
    TestSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)

    def override_get_db() -> Iterator[Session]:
        with TestSession() as session:
            yield session

    def override_no_runner():
        return None

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_assessment_runner] = override_no_runner

    try:
        with TestClient(app) as client:
            target_res = client.post(
                "/api/targets",
                json={"name": "503 Target", "base_url": "https://service-unavailable.test/"},
            )
            assert target_res.status_code == 201
            target_id = target_res.json()["id"]

            assess_res = client.post(f"/api/targets/{target_id}/assessments")
            assert assess_res.status_code == 201
            assessment_id = assess_res.json()["id"]

            # Start assessment with runner unavailable
            start_res = client.post(f"/api/assessments/{assessment_id}/start")
            assert start_res.status_code == 503
            assert start_res.json()["detail"] == "Assessment runner is unavailable"

            # Check that assessment was NOT left in running state, remains pending
            check_res = client.get(f"/api/assessments/{assessment_id}")
            assert check_res.status_code == 200
            assert check_res.json()["status"] == "pending"
            assert check_res.json()["started_at"] is None
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()


def test_normal_start_dispatches_runner_without_dependency_overrides(tmp_path, offline_guard):
    """Calling POST /api/assessments/{id}/start with default lifespan runner dispatches execution."""
    database_path = tmp_path / "stage2f_normal_start.sqlite"
    test_engine = create_engine(
        f"sqlite:///{database_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    event.listen(test_engine, "connect", enable_sqlite_foreign_keys)
    Base.metadata.create_all(test_engine)
    TestSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)

    def override_get_db() -> Iterator[Session]:
        with TestSession() as session:
            yield session

    approval_store = InMemoryApprovalStore()
    custom_runner = create_default_assessment_runner(
        session_factory=TestSession,
        approval_store=approval_store,
    )

    app.dependency_overrides[get_db] = override_get_db
    app.state.assessment_runner = custom_runner

    try:
        with TestClient(app) as client:
            target_res = client.post(
                "/api/targets",
                json={"name": "Normal Target", "base_url": "https://normal-start.test/"},
            )
            assert target_res.status_code == 201
            target_id = target_res.json()["id"]

            assess_res = client.post(f"/api/targets/{target_id}/assessments")
            assert assess_res.status_code == 201
            assessment_id = assess_res.json()["id"]

            # Start assessment - dispatches custom_runner in background
            start_res = client.post(f"/api/assessments/{assessment_id}/start")
            assert start_res.status_code == 200
            assert start_res.json()["status"] == "running"

            # Because no approval was added to approval_store, it fails closed with authorization_denied
            check_res = client.get(f"/api/assessments/{assessment_id}")
            assert check_res.status_code == 200
            assert check_res.json()["status"] == "failed"
            assert check_res.json()["outcome"] == "execution_failed"
            assert check_res.json()["error_code"] == "authorization_denied"
    finally:
        app.dependency_overrides.clear()
        if hasattr(app.state, "assessment_runner"):
            delattr(app.state, "assessment_runner")
        test_engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("scenario", "expected_status", "expected_outcome", "expected_error_code"),
    [
        ("missing_approval", "failed", "execution_failed", "authorization_denied"),
        ("expired_approval", "failed", "execution_failed", "authorization_denied"),
        ("revoked_approval", "failed", "execution_failed", "authorization_denied"),
        ("origin_mismatch", "failed", "execution_failed", "authorization_denied"),
        ("path_scope_denied", "failed", "execution_failed", "scope_denied"),
        ("valid_approval", "completed", "findings_detected", None),
    ],
)
async def test_authorization_integration_security_matrix(
    test_db,
    offline_guard,
    scenario: str,
    expected_status: str,
    expected_outcome: str,
    expected_error_code: str | None,
):
    """Verify that approval ID resolution strictly validates grant authorization and fails closed."""
    _, session_factory = test_db
    approval_store = InMemoryApprovalStore()

    with session_factory() as session:
        target = TargetApplication(
            name="Auth Test Target",
            base_url="https://auth-test.test/secure",
        )
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="running",
        )
        session.add(assessment)
        session.commit()
        target_id, assessment_id = target.id, assessment.id

    approval_id = f"approval_{target_id}_{assessment_id}"
    now = datetime.now(timezone.utc)

    if scenario == "missing_approval":
        pass
    elif scenario == "expired_approval":
        record = ManualApprovalRecord(
            approval_id=approval_id,
            target_application_id=target_id,
            assessment_id=assessment_id,
            approved_scheme="https",
            approved_hostname="auth-test.test",
            approved_port=443,
            allowed_path_prefix="/secure",
            query_policy=QueryPolicy.DENY_NON_EMPTY,
            issued_at=now - timedelta(hours=2),
            expires_at=now - timedelta(hours=1),
            audit_reference="AUDIT-EXPIRED",
            approval_statement="Expired manual grant",
        )
        approval_store.set(record)
    elif scenario == "revoked_approval":
        record = ManualApprovalRecord(
            approval_id=approval_id,
            target_application_id=target_id,
            assessment_id=assessment_id,
            approved_scheme="https",
            approved_hostname="auth-test.test",
            approved_port=443,
            allowed_path_prefix="/secure",
            query_policy=QueryPolicy.DENY_NON_EMPTY,
            issued_at=now - timedelta(minutes=10),
            expires_at=now + timedelta(hours=1),
            audit_reference="AUDIT-REVOKED",
            approval_statement="Revoked manual grant",
            revoked_at=now - timedelta(minutes=5),
        )
        approval_store.set(record)
    elif scenario == "origin_mismatch":
        record = ManualApprovalRecord(
            approval_id=approval_id,
            target_application_id=target_id,
            assessment_id=assessment_id,
            approved_scheme="http",
            approved_hostname="auth-test.test",
            approved_port=80,
            allowed_path_prefix="/secure",
            query_policy=QueryPolicy.DENY_NON_EMPTY,
            issued_at=now - timedelta(minutes=10),
            expires_at=now + timedelta(hours=1),
            audit_reference="AUDIT-ORIGIN-MISMATCH",
            approval_statement="Origin mismatch grant",
        )
        approval_store.set(record)
    elif scenario == "path_scope_denied":
        record = ManualApprovalRecord(
            approval_id=approval_id,
            target_application_id=target_id,
            assessment_id=assessment_id,
            approved_scheme="https",
            approved_hostname="auth-test.test",
            approved_port=443,
            allowed_path_prefix="/public",
            query_policy=QueryPolicy.DENY_NON_EMPTY,
            issued_at=now - timedelta(minutes=10),
            expires_at=now + timedelta(hours=1),
            audit_reference="AUDIT-PATH-SCOPE",
            approval_statement="Path restricted grant",
        )
        approval_store.set(record)
    elif scenario == "valid_approval":
        record = ManualApprovalRecord(
            approval_id=approval_id,
            target_application_id=target_id,
            assessment_id=assessment_id,
            approved_scheme="https",
            approved_hostname="auth-test.test",
            approved_port=443,
            allowed_path_prefix="/secure",
            query_policy=QueryPolicy.DENY_NON_EMPTY,
            issued_at=now - timedelta(minutes=10),
            expires_at=now + timedelta(hours=1),
            audit_reference="AUDIT-VALID",
            approval_statement="Valid manual grant",
        )
        approval_store.set(record)

    runner = create_default_assessment_runner(
        session_factory=session_factory,
        approval_store=approval_store,
        target_path="/secure",
    )

    outcome = await runner.run_assessment(assessment_id)

    assert outcome.status == expected_status
    assert outcome.outcome == expected_outcome
    assert outcome.error_code == expected_error_code

    with session_factory() as session:
        refreshed = session.get(Assessment, assessment_id)
        assert refreshed.status == expected_status
        assert refreshed.outcome == expected_outcome
        assert refreshed.error_code == expected_error_code
        findings = session.scalars(
            select(VulnerabilityFindingRecord).where(
                VulnerabilityFindingRecord.assessment_id == assessment_id
            )
        ).all()
        if expected_status == "completed":
            assert len(findings) > 0
        else:
            assert len(findings) == 0
