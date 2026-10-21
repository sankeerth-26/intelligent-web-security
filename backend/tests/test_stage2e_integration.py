"""Stage 2E integration tests.

Tests end-to-end integration across Stage 2B reconnaissance, Stage 2C vulnerability
detection, and Stage 2D vulnerability service through the Stage 2E SecurityPipeline.

All tests are strictly offline, deterministic, and use local test doubles.
"""

from __future__ import annotations

import asyncio
import http.client
import socket
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Sequence
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.authorization.contracts import (
    DerivedAssessmentGrant,
    ManualApprovalRecord,
    QueryPolicy,
)
from app.authorization.provider import AssessmentGrantProvider
from app.database import Base
from app.execution.contracts import ExecutionStatus
from app.execution.target import normalize_target_url
from app.models import Assessment, TargetApplication
from app.pipeline import (
    PipelineResult,
    SecurityPipeline,
    run_pipeline,
    run_pipeline_batch,
)
from app.reconnaissance.contracts import (
    ReconErrorCode,
    ReconnaissanceRequest,
    ReconnaissanceResult,
    ReconnaissanceTransportError,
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
    WebTransport001Rule,
)
from app.vulnerability_service import ServiceOutcome


# ---------------------------------------------------------------------------
# Test setup & helper fixtures
# ---------------------------------------------------------------------------


class _MemoryApprovalStore:
    def __init__(self, records: dict[str, ManualApprovalRecord] | None = None) -> None:
        self.records: dict[str, ManualApprovalRecord] = dict(records) if records else {}

    def get(self, approval_id: str) -> ManualApprovalRecord | None:
        return self.records.get(approval_id)


class _FakeAddressResolver:
    def __init__(self, addresses: tuple[str, ...] = ("93.184.216.34",)) -> None:
        self.addresses = addresses
        self.calls = 0

    async def resolve(self, _target):
        self.calls += 1
        return self.addresses


def _make_request(
    url: str = "https://example.test/app",
    *,
    target_id: int = 1,
    assessment_id: int = 10,
    approval_id: str | None = None,
    timeout: float = 2.0,
) -> ReconnaissanceRequest:
    actual_approval_id = approval_id or f"appr_{target_id}_{assessment_id}"
    return ReconnaissanceRequest(
        assessment_id=assessment_id,
        target_id=target_id,
        target=normalize_target_url(url),
        approval_id=actual_approval_id,
        timeout_seconds=timeout,
        limits=RequestLimits(),
        correlation_id="corr_2e",
    )


def _make_approval_record(
    request: ReconnaissanceRequest,
    stored_url: str,
    *,
    allowed_path_prefix: str = "/app",
    expires_delta: timedelta = timedelta(hours=1),
) -> ManualApprovalRecord:
    target = normalize_target_url(stored_url)
    now = datetime.now(timezone.utc)
    return ManualApprovalRecord(
        approval_id=request.approval_id,
        target_application_id=request.target_id,
        assessment_id=request.assessment_id,
        approved_scheme=target.scheme,
        approved_hostname=target.hostname,
        approved_port=target.effective_port,
        allowed_path_prefix=allowed_path_prefix,
        query_policy=QueryPolicy.DENY_NON_EMPTY,
        issued_at=now - timedelta(minutes=5),
        expires_at=now + expires_delta,
        approval_statement="Manual test authorization for Stage 2E integration tests.",
        audit_reference="audit_ref_stage2e",
    )


class PipelineTestHarness:
    """Manages ephemeral in-memory context for end-to-end pipeline execution."""

    def __init__(
        self,
        transport: FakeReconnaissanceTransport | None = None,
        *,
        resolver_addresses: tuple[str, ...] = ("93.184.216.34",),
        detector: VulnerabilityDetector | None = None,
    ) -> None:
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.transport = transport or FakeReconnaissanceTransport()
        self.resolver = _FakeAddressResolver(resolver_addresses)
        self.detector = detector
        self.approval_records: dict[str, ManualApprovalRecord] = {}

    def setup_target(
        self,
        request: ReconnaissanceRequest,
        *,
        assessment_status: str = "running",
        allowed_path_prefix: str = "/app",
        expires_delta: timedelta = timedelta(hours=1),
    ) -> None:
        with Session(self.engine) as session:
            target_url = request.target.original_url
            session.add(
                TargetApplication(
                    id=request.target_id,
                    name=f"target-{request.target_id}",
                    base_url=target_url,
                )
            )
            session.add(
                Assessment(
                    id=request.assessment_id,
                    target_application_id=request.target_id,
                    status=assessment_status,
                )
            )
            session.commit()
            self.approval_records[request.approval_id] = _make_approval_record(
                request,
                target_url,
                allowed_path_prefix=allowed_path_prefix,
                expires_delta=expires_delta,
            )

    def create_pipeline(self) -> tuple[SecurityPipeline, Session]:
        session = Session(self.engine)
        store = _MemoryApprovalStore(self.approval_records)
        provider = AssessmentGrantProvider(session, store)
        executor = ReconnaissanceExecutor(
            self.transport,
            grant_provider=provider,
            resolver=self.resolver,
        )
        pipeline = SecurityPipeline(executor, detector=self.detector)
        return pipeline, session

    def close(self) -> None:
        self.engine.dispose()


# ---------------------------------------------------------------------------
# A. Successful end-to-end analysis
# ---------------------------------------------------------------------------


class TestSuccessfulEndToEndAnalysis:
    """End-to-end flow from reconnaissance execution through vulnerability detection."""

    @pytest.mark.asyncio
    async def test_insecure_http_target_produces_transport_finding(self) -> None:
        """An HTTP target processed through 2B -> 2C -> 2D yields FINDINGS_DETECTED."""
        harness = PipelineTestHarness(
            transport=FakeReconnaissanceTransport(
                TransportResponse(
                    status_code=200,
                    content_type="text/html; charset=utf-8",
                    bytes_received=512,
                    headers={},
                )
            )
        )
        try:
            req = _make_request("http://example.test/app", target_id=1, assessment_id=101)
            harness.setup_target(req)
            pipeline, session = harness.create_pipeline()
            with session:
                result: PipelineResult = await pipeline.run(req)

            assert isinstance(result, PipelineResult)
            assert result.reconnaissance is not None
            assert result.reconnaissance.execution_status == ExecutionStatus.COMPLETED
            assert result.reconnaissance.status_code == 200

            # Stage 2D outcome and Stage 2C findings
            assert result.outcome == ServiceOutcome.FINDINGS_DETECTED
            assert len(result.findings) > 0
            transport_findings = [
                f for f in result.findings if f.rule_id == "WEB-TRANSPORT-001"
            ]
            assert transport_findings, "Expected WEB-TRANSPORT-001 finding for HTTP target"
            assert transport_findings[0].status == FindingStatus.CONFIRMED_OBSERVATION
            assert transport_findings[0].confidence == FindingConfidence.HIGH
            assert transport_findings[0].remediation_reference == "REM-2C/v1/WEB-TRANSPORT-001"
            assert result.error_code is None
        finally:
            harness.close()

    @pytest.mark.asyncio
    async def test_convenience_function_run_pipeline(self) -> None:
        """Standalone run_pipeline helper functions identically to SecurityPipeline.run."""
        harness = PipelineTestHarness()
        try:
            req = _make_request("http://example.test/app", target_id=2, assessment_id=102)
            harness.setup_target(req)
            pipeline, session = harness.create_pipeline()
            with session:
                result = await run_pipeline(
                    pipeline.executor, req, detector=pipeline.detector
                )

            assert result.reconnaissance is not None
            assert result.outcome == ServiceOutcome.FINDINGS_DETECTED
            assert any(f.rule_id == "WEB-TRANSPORT-001" for f in result.findings)
        finally:
            harness.close()


# ---------------------------------------------------------------------------
# B. Clean or no-finding analysis
# ---------------------------------------------------------------------------


class TestCleanOrNoFindingAnalysis:
    """Valid evidence that produces no findings yields ANALYSIS_COMPLETE."""

    @pytest.mark.asyncio
    async def test_https_target_with_transport_rule_only_yields_analysis_complete(self) -> None:
        """When an HTTPS target produces zero findings, outcome must be ANALYSIS_COMPLETE."""
        # Use a detector restricted to WebTransport001Rule: HTTPS target passes with no findings
        clean_detector = VulnerabilityDetector(rules=[WebTransport001Rule()])
        harness = PipelineTestHarness(detector=clean_detector)
        try:
            req = _make_request("https://example.test/app", target_id=3, assessment_id=103)
            harness.setup_target(req)
            pipeline, session = harness.create_pipeline()
            with session:
                result = await pipeline.run(req)

            assert result.reconnaissance is not None
            assert result.reconnaissance.execution_status == ExecutionStatus.COMPLETED
            assert result.outcome == ServiceOutcome.ANALYSIS_COMPLETE
            assert result.findings == ()
            assert result.error_code is None
        finally:
            harness.close()

    @pytest.mark.asyncio
    async def test_custom_injected_detector_returning_empty_findings(self) -> None:
        """Injected detector returning no findings produces ANALYSIS_COMPLETE with empty findings."""
        mock_detector = MagicMock(spec=VulnerabilityDetector)
        mock_detector.detect.return_value = []
        harness = PipelineTestHarness(detector=mock_detector)
        try:
            req = _make_request("https://example.test/app", target_id=4, assessment_id=104)
            harness.setup_target(req)
            pipeline, session = harness.create_pipeline()
            with session:
                result = await pipeline.run(req)

            assert result.outcome == ServiceOutcome.ANALYSIS_COMPLETE
            assert result.findings == ()
            assert result.error_code is None
        finally:
            harness.close()


# ---------------------------------------------------------------------------
# C. Insufficient evidence handling
# ---------------------------------------------------------------------------


class TestInsufficientEvidenceHandling:
    """Completed executions with incomplete evidence yield INSUFFICIENT_EVIDENCE."""

    @pytest.mark.asyncio
    async def test_missing_status_code_in_recon_yields_insufficient_evidence(self) -> None:
        """When reconnaissance completed without a status code, outcome is INSUFFICIENT_EVIDENCE."""
        harness = PipelineTestHarness()
        try:
            req = _make_request("https://example.test/app", target_id=5, assessment_id=105)
            harness.setup_target(req)
            pipeline, session = harness.create_pipeline()

            # Create a completed reconnaissance result missing status_code
            now = datetime.now(timezone.utc)
            recon_result = ReconnaissanceResult(
                schema_version="1",
                target_scheme="https",
                target_hostname="example.test",
                target_port=443,
                request_count=1,
                status_code=None,
                content_type=None,
                bytes_received=0,
                selected_headers={},
                warnings=(),
                errors=(),
                execution_id=req.assessment_id,
                stage_name="recon_metadata",
                stage_version="1",
                execution_status=ExecutionStatus.COMPLETED,
                started_at=now,
                finished_at=now,
                duration_ms=5,
            )

            with patch.object(pipeline.executor, "run", return_value=recon_result):
                with session:
                    result = await pipeline.run(req)

            assert result.outcome == ServiceOutcome.INSUFFICIENT_EVIDENCE
            assert result.findings == ()
            assert result.error_code is None
            assert result.outcome != ServiceOutcome.ANALYSIS_COMPLETE
            assert result.outcome != ServiceOutcome.EXECUTION_FAILED
        finally:
            harness.close()


# ---------------------------------------------------------------------------
# D. Reconnaissance failure handling
# ---------------------------------------------------------------------------


class TestReconnaissanceFailureHandling:
    """Reconnaissance failures preserve safe error codes and produce no findings."""

    @pytest.mark.asyncio
    async def test_scope_denied_produces_execution_failed(self) -> None:
        """Target outside allowed scope prefix yields EXECUTION_FAILED with scope_denied."""
        harness = PipelineTestHarness()
        try:
            # Request path is /unapproved, while approval is only for /app
            req = _make_request("https://example.test/unapproved", target_id=6, assessment_id=106)
            harness.setup_target(req, allowed_path_prefix="/app")
            pipeline, session = harness.create_pipeline()
            with session:
                result = await pipeline.run(req)

            assert result.reconnaissance is not None
            assert result.reconnaissance.execution_status == ExecutionStatus.FAILED
            assert result.outcome == ServiceOutcome.EXECUTION_FAILED
            assert result.error_code == ReconErrorCode.SCOPE_DENIED.value
            assert result.findings == ()
        finally:
            harness.close()

    @pytest.mark.asyncio
    async def test_transport_error_produces_execution_failed(self) -> None:
        """Transport error yields EXECUTION_FAILED with transport_error code."""
        failing_transport = FakeReconnaissanceTransport(
            error=ReconnaissanceTransportError(ReconErrorCode.TRANSPORT_ERROR)
        )
        harness = PipelineTestHarness(transport=failing_transport)
        try:
            req = _make_request("https://example.test/app", target_id=7, assessment_id=107)
            harness.setup_target(req)
            pipeline, session = harness.create_pipeline()
            with session:
                result = await pipeline.run(req)

            assert result.reconnaissance is not None
            assert result.reconnaissance.execution_status == ExecutionStatus.FAILED
            assert result.outcome == ServiceOutcome.EXECUTION_FAILED
            assert result.error_code == ReconErrorCode.TRANSPORT_ERROR.value
            assert result.findings == ()
        finally:
            harness.close()

    @pytest.mark.asyncio
    async def test_expired_approval_produces_authorization_denied(self) -> None:
        """Expired approval produces authorization_denied error code."""
        harness = PipelineTestHarness()
        try:
            req = _make_request("https://example.test/app", target_id=8, assessment_id=108)
            # Setup approval that expired 1 hour ago
            harness.setup_target(req, expires_delta=-timedelta(hours=1))
            pipeline, session = harness.create_pipeline()
            with session:
                result = await pipeline.run(req)

            assert result.outcome == ServiceOutcome.EXECUTION_FAILED
            assert result.error_code == ReconErrorCode.AUTHORIZATION_DENIED.value
            assert result.findings == ()
        finally:
            harness.close()


# ---------------------------------------------------------------------------
# E. Reconnaissance timeout handling
# ---------------------------------------------------------------------------


class TestReconnaissanceTimeoutHandling:
    """Timed-out executions produce EXECUTION_TIMED_OUT with empty findings."""

    @pytest.mark.asyncio
    async def test_timed_out_reconnaissance_produces_execution_timed_out(self) -> None:
        """Timeout in reconnaissance maps cleanly to EXECUTION_TIMED_OUT."""
        harness = PipelineTestHarness()
        try:
            req = _make_request("https://example.test/app", target_id=9, assessment_id=109)
            harness.setup_target(req)
            pipeline, session = harness.create_pipeline()

            now = datetime.now(timezone.utc)
            timed_out_recon = ReconnaissanceResult(
                schema_version="1",
                target_scheme="https",
                target_hostname="example.test",
                target_port=443,
                request_count=1,
                status_code=None,
                content_type=None,
                bytes_received=0,
                selected_headers={},
                warnings=(),
                errors=(ReconErrorCode.TIMED_OUT,),
                execution_id=req.assessment_id,
                stage_name="recon_metadata",
                stage_version="1",
                execution_status=ExecutionStatus.TIMED_OUT,
                started_at=now,
                finished_at=now,
                duration_ms=2000,
            )

            with patch.object(pipeline.executor, "run", return_value=timed_out_recon):
                with session:
                    result = await pipeline.run(req)

            assert result.outcome == ServiceOutcome.EXECUTION_TIMED_OUT
            assert result.error_code == ReconErrorCode.TIMED_OUT.value
            assert result.findings == ()
            assert result.outcome != ServiceOutcome.EXECUTION_FAILED
            assert result.outcome != ServiceOutcome.ANALYSIS_COMPLETE
        finally:
            harness.close()


# ---------------------------------------------------------------------------
# F. Malformed or invalid input handling
# ---------------------------------------------------------------------------


class TestInvalidInputHandling:
    """Invalid requests produce INVALID_INPUT without unhandled exceptions."""

    @pytest.mark.asyncio
    async def test_non_recon_request_input_produces_invalid_input(self) -> None:
        """Passing non-ReconnaissanceRequest yields INVALID_INPUT and error_code."""
        harness = PipelineTestHarness()
        try:
            pipeline, session = harness.create_pipeline()
            with session:
                res_none = await pipeline.run(None)  # type: ignore[arg-type]
                res_dict = await pipeline.run({"invalid": "data"})  # type: ignore[arg-type]
                res_int = await pipeline.run(12345)  # type: ignore[arg-type]

            for res in (res_none, res_dict, res_int):
                assert res.reconnaissance is None
                assert res.outcome == ServiceOutcome.INVALID_INPUT
                assert res.error_code == "invalid_input"
                assert res.findings == ()
        finally:
            harness.close()


# ---------------------------------------------------------------------------
# G. Exception safety and no information leakage
# ---------------------------------------------------------------------------


class TestExceptionSafetyAndNoLeakage:
    """Orchestration exceptions must be safely contained without leaking internal messages."""

    @pytest.mark.asyncio
    async def test_executor_unexpected_exception_caught_safely(self) -> None:
        """Unexpected exception from executor.run yields EXECUTION_FAILED with internal_error."""
        harness = PipelineTestHarness()
        try:
            req = _make_request("https://example.test/app", target_id=10, assessment_id=110)
            harness.setup_target(req)
            pipeline, session = harness.create_pipeline()

            secret_msg = "SENSITIVE_DB_CREDENTIAL_LEAK"
            with patch.object(pipeline.executor, "run", side_effect=RuntimeError(secret_msg)):
                with session:
                    result = await pipeline.run(req)

            assert result.reconnaissance is None
            assert result.outcome == ServiceOutcome.EXECUTION_FAILED
            assert result.error_code == ReconErrorCode.INTERNAL_ERROR.value
            assert result.findings == ()
            # Ensure raw exception text is never exposed in error_code or string representation
            assert secret_msg not in (result.error_code or "")
            assert secret_msg not in repr(result)
        finally:
            harness.close()

    @pytest.mark.asyncio
    async def test_detector_unexpected_exception_caught_safely(self) -> None:
        """Unexpected exception during detector execution yields safe EXECUTION_FAILED."""
        crashing_detector = MagicMock(spec=VulnerabilityDetector)
        secret_msg = "DETECTOR_ENGINE_CRASH_SECRET"
        crashing_detector.detect.side_effect = RuntimeError(secret_msg)

        harness = PipelineTestHarness(detector=crashing_detector)
        try:
            req = _make_request("https://example.test/app", target_id=11, assessment_id=111)
            harness.setup_target(req)
            pipeline, session = harness.create_pipeline()
            with session:
                result = await pipeline.run(req)

            assert result.outcome == ServiceOutcome.EXECUTION_FAILED
            assert result.error_code == ReconErrorCode.INTERNAL_ERROR.value
            assert result.findings == ()
            assert secret_msg not in (result.error_code or "")
            assert secret_msg not in repr(result)
        finally:
            harness.close()


# ---------------------------------------------------------------------------
# H. Error code safety and allowlist validation
# ---------------------------------------------------------------------------


class TestErrorCodeSafety:
    """All error codes must adhere to recognized contracts."""

    @pytest.mark.asyncio
    async def test_unrecognized_error_code_in_recon_falls_back_to_internal_error(self) -> None:
        """Unrecognized error string in reconnaissance result falls back to safe internal_error."""
        harness = PipelineTestHarness()
        try:
            req = _make_request("https://example.test/app", target_id=12, assessment_id=112)
            harness.setup_target(req)
            pipeline, session = harness.create_pipeline()

            now = datetime.now(timezone.utc)
            # Create a failed result and inject an unrecognized error code
            recon_result = ReconnaissanceResult(
                schema_version="1",
                target_scheme="https",
                target_hostname="example.test",
                target_port=443,
                request_count=1,
                status_code=None,
                content_type=None,
                bytes_received=0,
                selected_headers={},
                warnings=(),
                errors=(ReconErrorCode.TRANSPORT_ERROR,),
                execution_id=req.assessment_id,
                stage_name="recon_metadata",
                stage_version="1",
                execution_status=ExecutionStatus.FAILED,
                started_at=now,
                finished_at=now,
                duration_ms=10,
            )
            # Inject unvetted code into frozen dataclass
            unrecognized_code = "ARBITRARY_UNVETTED_ERROR_CODE"
            object.__setattr__(recon_result, "errors", (unrecognized_code,))

            with patch.object(pipeline.executor, "run", return_value=recon_result):
                with session:
                    result = await pipeline.run(req)

            assert result.outcome == ServiceOutcome.EXECUTION_FAILED
            assert result.error_code == ReconErrorCode.INTERNAL_ERROR.value
            assert unrecognized_code not in (result.error_code or "")
            assert result.findings == ()
        finally:
            harness.close()


# ---------------------------------------------------------------------------
# I. Batch orchestration and failure isolation
# ---------------------------------------------------------------------------


class TestBatchOrchestrationAndIsolation:
    """Batch pipeline maintains order and isolates per-item failures."""

    @pytest.mark.asyncio
    async def test_empty_batch_returns_empty_tuple(self) -> None:
        """Empty sequence returns empty tuple."""
        harness = PipelineTestHarness()
        try:
            pipeline, session = harness.create_pipeline()
            with session:
                results = await pipeline.run_batch([])
                assert results == ()
                results_none = await pipeline.run_batch(None)  # type: ignore[arg-type]
                assert results_none == ()
        finally:
            harness.close()

    @pytest.mark.asyncio
    async def test_batch_execution_order_and_failure_isolation(self) -> None:
        """One item failing or crashing does not disrupt subsequent or preceding items."""
        harness = PipelineTestHarness()
        try:
            req1 = _make_request("http://example.test/app", target_id=13, assessment_id=113)
            req2 = _make_request("https://example.test/app", target_id=14, assessment_id=114)
            req3 = _make_request("http://example.test/app", target_id=15, assessment_id=115)

            harness.setup_target(req1)
            harness.setup_target(req2)
            harness.setup_target(req3)

            pipeline, session = harness.create_pipeline()

            # Mock executor to succeed on req1 and req3, but raise an unexpected error on req2
            orig_run = pipeline.executor.run

            async def selective_run(request):
                if request.target_id == 14:
                    raise RuntimeError("Unexpected failure on item 2")
                return await orig_run(request)

            with patch.object(pipeline.executor, "run", side_effect=selective_run):
                with session:
                    batch_results = await pipeline.run_batch([req1, req2, req3])

            assert isinstance(batch_results, tuple)
            assert len(batch_results) == 3

            # Item 1 succeeded
            assert batch_results[0].reconnaissance is not None
            assert batch_results[0].outcome == ServiceOutcome.FINDINGS_DETECTED
            assert any(f.rule_id == "WEB-TRANSPORT-001" for f in batch_results[0].findings)

            # Item 2 failed safely in isolation
            assert batch_results[1].reconnaissance is None
            assert batch_results[1].outcome == ServiceOutcome.EXECUTION_FAILED
            assert batch_results[1].error_code == ReconErrorCode.INTERNAL_ERROR.value
            assert batch_results[1].findings == ()

            # Item 3 processed successfully despite preceding failure
            assert batch_results[2].reconnaissance is not None
            assert batch_results[2].outcome == ServiceOutcome.FINDINGS_DETECTED
            assert any(f.rule_id == "WEB-TRANSPORT-001" for f in batch_results[2].findings)
        finally:
            harness.close()

    @pytest.mark.asyncio
    async def test_convenience_function_run_pipeline_batch(self) -> None:
        """Standalone run_pipeline_batch helper functions identically to SecurityPipeline.run_batch."""
        harness = PipelineTestHarness()
        try:
            req1 = _make_request("http://example.test/app", target_id=16, assessment_id=116)
            harness.setup_target(req1)
            pipeline, session = harness.create_pipeline()
            with session:
                results = await run_pipeline_batch(pipeline.executor, [req1])

            assert len(results) == 1
            assert results[0].outcome == ServiceOutcome.FINDINGS_DETECTED
        finally:
            harness.close()


# ---------------------------------------------------------------------------
# J. Strictly offline verification
# ---------------------------------------------------------------------------


class TestOfflineGuarantee:
    """SecurityPipeline execution must never perform network operations."""

    @pytest.mark.asyncio
    async def test_pipeline_does_not_open_sockets(self, monkeypatch) -> None:
        """socket.create_connection must never be called during pipeline execution."""
        calls: list[tuple] = []

        def spy_create_connection(*args, **kwargs):
            calls.append(args)
            raise AssertionError("Pipeline attempted network socket connection!")

        monkeypatch.setattr(socket, "create_connection", spy_create_connection)

        harness = PipelineTestHarness()
        try:
            req = _make_request("https://example.test/app", target_id=17, assessment_id=117)
            harness.setup_target(req)
            pipeline, session = harness.create_pipeline()
            with session:
                await pipeline.run(req)

            assert calls == [], "No socket calls expected during pipeline execution"
        finally:
            harness.close()

    @pytest.mark.asyncio
    async def test_pipeline_does_not_invoke_urllib_or_httplib(self, monkeypatch) -> None:
        """urllib and http.client must never be invoked during pipeline execution."""
        calls: list[str] = []

        def spy_urlopen(url, *args, **kwargs):
            calls.append(str(url))
            raise AssertionError("Pipeline attempted urllib HTTP request!")

        class SpyHTTPConnection(http.client.HTTPConnection):
            def __init__(self, *args, **kwargs):
                calls.append("HTTPConnection instantiated")
                raise AssertionError("Pipeline attempted http.client connection!")

        monkeypatch.setattr(urllib.request, "urlopen", spy_urlopen)
        monkeypatch.setattr(http.client, "HTTPConnection", SpyHTTPConnection)

        harness = PipelineTestHarness()
        try:
            req = _make_request("https://example.test/app", target_id=18, assessment_id=118)
            harness.setup_target(req)
            pipeline, session = harness.create_pipeline()
            with session:
                await pipeline.run(req)

            assert calls == [], "No HTTP client calls expected during pipeline execution"
        finally:
            harness.close()
