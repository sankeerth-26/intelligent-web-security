"""Internal reconnaissance orchestration over Stage 2A and injected fakes."""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from uuid import uuid4

from app.authorization.contracts import AuthorizationGrantDenied
from app.authorization.provider import AssessmentGrantProvider
from app.execution.contracts import (
    ExecutionFailure,
    ExecutionRequest,
    ExecutionResult,
    ExecutionStatus,
    ExecutorOutput,
    StageDefinition,
    TrustedAuthorizationContext,
)
from app.execution.runner import DEFAULT_MAX_TIMEOUT_SECONDS, ExecutionRunner
from app.simulated_probes import ProbeEvidence, analyse_fixture

from .contracts import (
    ALLOWED_METADATA_HEADERS,
    EVALUATED_SECURITY_HEADERS,
    SCHEMA_VERSION,
    ReconErrorCode,
    ReconnaissancePolicyError,
    ReconnaissanceRequest,
    ReconnaissanceResult,
    ReconnaissanceTransportError,
    ReconnaissanceWarningCode,
    RequestBudget,
    RequestLimits,
    TransportResponse,
)
from .policy import AuthorizationPolicy, DestinationSafetyPolicy
from .transport import (
    AddressResolver,
    FakeReconnaissanceTransport,
    ReconnaissanceTransport,
)


_RESULT_KEYS = frozenset(
    {"request_count", "status_code", "content_type", "bytes_received", "selected_headers"}
)
_MIME_TYPE = re.compile(r"^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$")


class _Stage2AReconExecutor:
    def __init__(
        self,
        request: ReconnaissanceRequest,
        transport: ReconnaissanceTransport,
        limits: RequestLimits,
    ) -> None:
        self._request = request
        self._transport = transport
        self._limits = limits
        self._budget = RequestBudget(limits.max_requests)
        self.failure_code: ReconErrorCode | None = None
        self.header_evidence: dict[str, str] | None = None
        self.probe_evidence: ProbeEvidence | None = None

    @property
    def request_count(self) -> int:
        return self._budget.request_count

    async def execute(self, context) -> ExecutorOutput:
        if (
            context.assessment_id != self._request.assessment_id
            or context.target_id != self._request.target_id
            or context.target.scope_key() != self._request.target.scope_key()
            or context.stage.name != self._request.stage_name
            or context.stage.version != self._request.stage_version
        ):
            self.failure_code = ReconErrorCode.SCOPE_DENIED
            raise ExecutionFailure()

        self._budget.consume_request()
        try:
            response = await self._transport.get_metadata(
                context.target,
                max_response_bytes=self._limits.max_response_bytes,
            )
            output = _response_to_output(
                response, self._limits, self._budget.request_count
            )
            self.header_evidence = {
                name: value
                for name, value in response.headers.items()
                if name in EVALUATED_SECURITY_HEADERS
            }
            # Only the fake transport can supply page text, so no other transport
            # can ever feed the SQL injection and XSS rules.
            if isinstance(self._transport, FakeReconnaissanceTransport):
                fixture = self._transport.get_probe_fixture(context.target)
                if fixture is not None:
                    self.probe_evidence = analyse_fixture(fixture)
            return output
        except ReconnaissanceTransportError as exc:
            self.failure_code = exc.code
            raise ExecutionFailure() from None
        except ReconnaissancePolicyError as exc:
            self.failure_code = exc.code
            raise ExecutionFailure() from None
        except TimeoutError:
            self.failure_code = ReconErrorCode.TRANSPORT_ERROR
            raise ExecutionFailure() from None
        except (TypeError, ValueError):
            self.failure_code = ReconErrorCode.INVALID_RESPONSE_METADATA
            raise ExecutionFailure() from None


def _content_type_category(content_type: str | None) -> str:
    if content_type is None:
        return "unknown"
    mime = content_type.split(";", 1)[0].strip().lower()
    if not _MIME_TYPE.fullmatch(mime):
        raise ReconnaissancePolicyError(ReconErrorCode.INVALID_RESPONSE_METADATA)
    return mime.replace("/", "_")


def _response_to_output(
    response: TransportResponse,
    limits: RequestLimits,
    request_count: int,
) -> ExecutorOutput:
    if not isinstance(response, TransportResponse):
        raise ReconnaissancePolicyError(ReconErrorCode.INVALID_RESPONSE_METADATA)
    if response.bytes_received > limits.max_response_bytes:
        raise ReconnaissancePolicyError(ReconErrorCode.RESPONSE_TOO_LARGE)
    headers: dict[str, str] = {}
    for name in response.headers:
        if name not in ALLOWED_METADATA_HEADERS:
            raise ReconnaissancePolicyError(ReconErrorCode.INVALID_RESPONSE_METADATA)
        # The execution record stores presence only, never untrusted values.
        headers[name.replace("-", "_")] = "present"
    warnings = (
        (ReconnaissanceWarningCode.HTTP_ERROR_STATUS.value,)
        if response.status_code >= 400
        else (
            (ReconnaissanceWarningCode.REDIRECT_NOT_FOLLOWED.value,)
            if 300 <= response.status_code < 400
            else ()
        )
    )
    return ExecutorOutput(
        data={
            "request_count": request_count,
            "status_code": response.status_code,
            "content_type": _content_type_category(response.content_type),
            "bytes_received": response.bytes_received,
            "selected_headers": headers,
        },
        warnings=warnings,
    )


def _result_from_execution(
    request: ReconnaissanceRequest,
    execution: ExecutionResult,
    *,
    failure_code: ReconErrorCode | None = None,
    request_count: int,
    header_evidence: dict[str, str] | None = None,
    probe_evidence: ProbeEvidence | None = None,
) -> ReconnaissanceResult:
    data = execution.data
    status_code = data.get("status_code")
    errors: tuple[ReconErrorCode, ...] = ()
    if execution.status == ExecutionStatus.TIMED_OUT:
        errors = (ReconErrorCode.TIMED_OUT,)
    elif execution.status == ExecutionStatus.FAILED:
        errors = (failure_code or ReconErrorCode.INTERNAL_ERROR,)
    warnings = tuple(ReconnaissanceWarningCode(code) for code in execution.warnings)
    return ReconnaissanceResult(
        schema_version=SCHEMA_VERSION,
        target_scheme=request.target.scheme,
        target_hostname=request.target.hostname,
        target_port=request.target.effective_port,
        request_count=int(data.get("request_count", request_count)),
        status_code=status_code if isinstance(status_code, int) else None,
        content_type=data.get("content_type") if isinstance(data.get("content_type"), str) else None,
        bytes_received=int(data.get("bytes_received", 0)),
        selected_headers=data.get("selected_headers", {}),
        warnings=warnings,
        errors=errors,
        execution_id=execution.execution_id,
        stage_name=execution.stage.name,
        stage_version=execution.stage.version,
        execution_status=execution.status,
        started_at=execution.started_at,
        finished_at=execution.finished_at,
        duration_ms=execution.duration_ms,
        header_evidence=(
            header_evidence
            if execution.status == ExecutionStatus.COMPLETED
            else None
        ),
        probe_evidence=(
            probe_evidence if execution.status == ExecutionStatus.COMPLETED else None
        ),
    )


def _policy_failure_result(
    request: ReconnaissanceRequest,
    code: ReconErrorCode,
) -> ReconnaissanceResult:
    now = datetime.now(timezone.utc)
    return ReconnaissanceResult(
        schema_version=SCHEMA_VERSION,
        target_scheme=request.target.scheme,
        target_hostname=request.target.hostname,
        target_port=request.target.effective_port,
        request_count=0,
        status_code=None,
        content_type=None,
        bytes_received=0,
        selected_headers={},
        warnings=(),
        errors=(code,),
        execution_id=uuid4(),
        stage_name=request.stage_name,
        stage_version=request.stage_version,
        execution_status=ExecutionStatus.FAILED,
        started_at=now,
        finished_at=now,
        duration_ms=0,
    )


class ReconnaissanceExecutor:
    """Run metadata collection through Stage 2A using only an injected transport.

    No HTTP transport is implemented or registered. The executor has no API
    integration. A future network transport must enforce and pin the actual
    destination address at connection time before it can be introduced.
    """

    def __init__(
        self,
        transport: ReconnaissanceTransport,
        *,
        grant_provider: AssessmentGrantProvider,
        resolver: AddressResolver,
        authorization_policy: AuthorizationPolicy | None = None,
        destination_policy: DestinationSafetyPolicy | None = None,
    ) -> None:
        self._transport = transport
        self._grant_provider = grant_provider
        self._resolver = resolver
        self._authorization_policy = authorization_policy or AuthorizationPolicy()
        self._destination_policy = destination_policy or DestinationSafetyPolicy()

    async def run(self, request: ReconnaissanceRequest) -> ReconnaissanceResult:
        try:
            grant = self._grant_provider.derive(
                target_application_id=request.target_id,
                assessment_id=request.assessment_id,
                approval_id=request.approval_id,
            )
            # The request can select IDs, but the provider's stored target is
            # the sole target value passed into policy and later execution.
            if request.target.scope_key() != grant.target.scope_key():
                raise ReconnaissancePolicyError(ReconErrorCode.SCOPE_DENIED)
            self._authorization_policy.authorize(
                grant.target,
                grant,
                target_application_id=request.target_id,
                assessment_id=request.assessment_id,
                now=grant.derived_at,
            )
        except ReconnaissancePolicyError as exc:
            return _policy_failure_result(request, exc.code)
        except AuthorizationGrantDenied as exc:
            return _policy_failure_result(
                request,
                ReconErrorCode.SCOPE_DENIED
                if exc.scope_denied
                else ReconErrorCode.AUTHORIZATION_DENIED,
            )

        try:
            resolved_addresses = await self._resolver.resolve(grant.target)
            self._destination_policy.validate(grant.target, resolved_addresses)
        except ReconnaissancePolicyError as exc:
            return _policy_failure_result(request, exc.code)
        except Exception:
            return _policy_failure_result(request, ReconErrorCode.TRANSPORT_ERROR)

        adapter = _Stage2AReconExecutor(request, self._transport, request.limits)
        stage = StageDefinition(
            name=request.stage_name,
            version=request.stage_version,
            allowed_data_keys=_RESULT_KEYS,
        )
        execution_request = ExecutionRequest(
            assessment_id=request.assessment_id,
            target_id=request.target_id,
            target_url=grant.target.original_url,
            stage=stage,
            timeout_seconds=min(request.timeout_seconds, DEFAULT_MAX_TIMEOUT_SECONDS),
            correlation_id=request.correlation_id or None,
        )
        try:
            execution = await ExecutionRunner(
                adapter,
                max_timeout_seconds=DEFAULT_MAX_TIMEOUT_SECONDS,
            ).run(
                execution_request,
                authorization_context=TrustedAuthorizationContext(
                    target_application_id=grant.target_application_id,
                    assessment_id=grant.assessment_id,
                    scope=grant.target,
                ),
            )
        except Exception:
            # Unexpected orchestration exceptions return only a stable error code.
            return _policy_failure_result(request, ReconErrorCode.INTERNAL_ERROR)
        return _result_from_execution(
            request,
            execution,
            failure_code=adapter.failure_code,
            request_count=adapter.request_count,
            header_evidence=adapter.header_evidence,
            probe_evidence=adapter.probe_evidence,
        )
