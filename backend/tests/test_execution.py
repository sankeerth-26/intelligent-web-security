"""Offline tests for the internal Stage 2A execution foundation."""

from __future__ import annotations

import asyncio
import logging
import socket
from dataclasses import FrozenInstanceError
from datetime import datetime, timezone
from uuid import uuid4

import pytest

from app.execution import (
    DefaultDenyScopePolicy,
    ExecutionErrorCode,
    ExecutionFailure,
    ExecutionRequest,
    ExecutionRejected,
    ExecutionResult,
    ExecutionRunner,
    ExecutionStatus,
    ExecutorOutput,
    InvalidExecutionTransition,
    ScopeDenied,
    StageDefinition,
    TargetNormalizationError,
    TrustedAuthorizationContext,
    normalize_target_url,
    transition_execution_status,
)


STAGE = StageDefinition(
    name="local_test",
    version="1",
    allowed_data_keys=frozenset({"outcome", "count", "nested"}),
)


def make_request(
    target_url: str = "https://Example.test/path", timeout_seconds: float = 0.5
) -> ExecutionRequest:
    return ExecutionRequest(
        assessment_id=17,
        target_id=8,
        target_url=target_url,
        stage=STAGE,
        timeout_seconds=timeout_seconds,
        correlation_id="test-run-17",
    )


def _trusted_context(
    request: ExecutionRequest, scope=None
) -> TrustedAuthorizationContext:
    return TrustedAuthorizationContext(
        target_application_id=request.target_id,
        assessment_id=request.assessment_id,
        scope=scope or normalize_target_url(request.target_url),
    )


@pytest.mark.parametrize(
    ("current", "requested"),
    [
        (ExecutionStatus.CREATED, ExecutionStatus.RUNNING),
        (ExecutionStatus.RUNNING, ExecutionStatus.COMPLETED),
        (ExecutionStatus.RUNNING, ExecutionStatus.FAILED),
        (ExecutionStatus.RUNNING, ExecutionStatus.TIMED_OUT),
    ],
)
def test_valid_execution_transitions(
    current: ExecutionStatus, requested: ExecutionStatus
) -> None:
    assert transition_execution_status(current, requested) == requested


@pytest.mark.parametrize(
    ("current", "requested"),
    [
        (ExecutionStatus.CREATED, ExecutionStatus.COMPLETED),
        (ExecutionStatus.CREATED, ExecutionStatus.FAILED),
        (ExecutionStatus.RUNNING, ExecutionStatus.CREATED),
        (ExecutionStatus.RUNNING, ExecutionStatus.RUNNING),
        (ExecutionStatus.COMPLETED, ExecutionStatus.RUNNING),
        (ExecutionStatus.FAILED, ExecutionStatus.COMPLETED),
        (ExecutionStatus.TIMED_OUT, ExecutionStatus.RUNNING),
    ],
)
def test_invalid_execution_transitions(
    current: ExecutionStatus, requested: ExecutionStatus
) -> None:
    with pytest.raises(InvalidExecutionTransition):
        transition_execution_status(current, requested)


@pytest.mark.parametrize(
    ("url", "scheme", "hostname", "port", "path"),
    [
        ("http://Example.COM", "http", "example.com", 80, "/"),
        ("https://Example.COM/Path", "https", "example.com", 443, "/Path"),
        ("http://example.com:8088/a", "http", "example.com", 8088, "/a"),
        ("https://b\u00fccher.example/\u00c4", "https", "xn--bcher-kva.example", 443, "/\u00c4"),
        ("http://[2001:db8::1]/", "http", "2001:db8::1", 80, "/"),
    ],
)
def test_normalizes_authority_without_rewriting_path(
    url: str, scheme: str, hostname: str, port: int, path: str
) -> None:
    normalized = normalize_target_url(url)

    assert normalized.scheme == scheme
    assert normalized.hostname == hostname
    assert normalized.effective_port == port
    assert normalized.path == path
    assert normalized.original_url == url


def test_default_and_explicit_default_ports_have_same_scope() -> None:
    implicit = normalize_target_url("https://example.test/item")
    explicit = normalize_target_url("https://EXAMPLE.TEST:443/item")

    assert implicit.effective_port == explicit.effective_port == 443
    assert implicit.scope_key() == explicit.scope_key()
    assert explicit.original_url.endswith(":443/item")


def test_preserves_path_case_and_trailing_slash() -> None:
    no_slash = normalize_target_url("https://example.test/Case")
    with_slash = normalize_target_url("https://example.test/Case/")
    different_case = normalize_target_url("https://example.test/case/")

    assert no_slash.path == "/Case"
    assert with_slash.path == "/Case/"
    assert different_case.path == "/case/"
    assert len({no_slash.scope_key(), with_slash.scope_key(), different_case.scope_key()}) == 3


def test_preserves_query_and_fragment_but_excludes_fragment_from_request_target() -> None:
    normalized = normalize_target_url(
        "https://example.test/a?token=private%2Fvalue#client-fragment"
    )

    assert normalized.query == "token=private%2Fvalue"
    assert normalized.has_query
    assert normalized.fragment == "client-fragment"
    assert normalized.has_fragment
    assert normalized.request_target == "/a?token=private%2Fvalue"
    assert "private" not in repr(normalized)


def test_preserves_explicit_empty_query_and_fragment_delimiters() -> None:
    normalized = normalize_target_url("http://example.test/path?#")

    assert normalized.has_query and normalized.query == ""
    assert normalized.has_fragment and normalized.fragment == ""
    assert normalized.request_target == "/path?"


@pytest.mark.parametrize(
    "url",
    [
        "",
        "example.test/path",
        "ftp://example.test/path",
        "http:///path",
        "http://",
        "http://example.test:bad/path",
        "http://example.test:65536/path",
        "http://bad_host.test/path",
        "http://user:secret@example.test/path",
        "https://example.test/a b",
    ],
)
def test_rejects_invalid_or_ambiguous_target_urls(url: str) -> None:
    with pytest.raises(TargetNormalizationError):
        normalize_target_url(url)


def test_normalization_does_not_resolve_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden_dns(*_args, **_kwargs):
        raise AssertionError("DNS resolution must not occur")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden_dns)
    assert normalize_target_url("https://example.test/a").hostname == "example.test"


class SuccessfulExecutor:
    async def execute(self, context):
        assert context.deadline_monotonic > 0
        return ExecutorOutput(data={"outcome": "local-ok", "count": 1}, warnings=("offline_only",))


class TypedFailureExecutor:
    async def execute(self, _context):
        raise ExecutionFailure()


class UnexpectedFailureExecutor:
    async def execute(self, _context):
        raise RuntimeError("private query token=do-not-log")


class SlowExecutor:
    async def execute(self, _context):
        await asyncio.sleep(0.1)
        return ExecutorOutput()


class CooperativeExecutor:
    def __init__(self) -> None:
        self.cancelled = False
        self.running = False

    async def execute(self, _context):
        self.running = True
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            self.cancelled = True
            raise
        finally:
            self.running = False


class TimeoutErrorExecutor:
    async def execute(self, _context):
        raise TimeoutError("private executor detail")


class UnsupportedPayload:
    pass


class CountingExecutor:
    def __init__(self, output: ExecutorOutput | None = None) -> None:
        self.calls = 0
        self.output = output or ExecutorOutput()

    async def execute(self, _context):
        self.calls += 1
        return self.output


def test_runner_returns_immutable_success_result_and_structured_events(caplog) -> None:
    caplog.set_level(logging.INFO, logger="app.execution")
    request = make_request("https://example.test/path?token=must-not-log")
    result = asyncio.run(
        ExecutionRunner(SuccessfulExecutor()).run(
            request,
            authorization_context=_trusted_context(request),
        )
    )

    assert result.status == ExecutionStatus.COMPLETED
    assert result.assessment_id == 17
    assert result.target_id == 8
    assert result.stage == STAGE
    assert result.execution_id.int != 0
    assert result.started_at.tzinfo == timezone.utc
    assert result.finished_at >= result.started_at
    assert result.duration_ms >= 0
    assert result.warnings == ("offline_only",)
    assert result.data["outcome"] == "local-ok"
    with pytest.raises(TypeError):
        result.data["outcome"] = "changed"

    events = [record for record in caplog.records if hasattr(record, "execution_event")]
    assert [record.execution_event for record in events] == [
        "execution_started",
        "execution_completed",
    ]
    assert all(record.assessment_id == 17 for record in events)
    assert all(record.target_id == 8 for record in events)
    assert all(record.correlation_id == "test-run-17" for record in events)
    assert events[-1].duration_ms >= 0
    assert "must-not-log" not in caplog.text


def test_scope_defaults_to_deny_and_does_not_invoke_executor() -> None:
    executor = CountingExecutor()
    request = make_request()

    with pytest.raises(ScopeDenied) as caught:
        asyncio.run(ExecutionRunner(executor).run(request))

    assert caught.value.error.code == ExecutionErrorCode.SCOPE_DENIED
    assert executor.calls == 0


def test_injected_trusted_scope_can_approve_exact_normalized_target() -> None:
    executor = CountingExecutor(ExecutorOutput(data={"outcome": "local"}))
    request = make_request("https://EXAMPLE.test/path")
    trusted_context = _trusted_context(
        request, normalize_target_url("https://example.test:443/path")
    )

    result = asyncio.run(
        ExecutionRunner(executor).run(
            request, authorization_context=trusted_context
        )
    )

    assert result.status == ExecutionStatus.COMPLETED
    assert executor.calls == 1


def test_scope_mismatch_is_denied_before_executor_invocation() -> None:
    executor = CountingExecutor()
    request = make_request("https://example.test/allowed")
    trusted_context = _trusted_context(
        request, normalize_target_url("https://example.test/different")
    )

    with pytest.raises(ScopeDenied):
        asyncio.run(
            ExecutionRunner(executor).run(
                request, authorization_context=trusted_context
            )
        )
    assert executor.calls == 0


@pytest.mark.parametrize(
    ("context_target_id", "context_assessment_id"),
    [(9, 17), (8, 18)],
)
def test_trusted_context_cannot_be_reused_for_another_target_or_assessment(
    context_target_id: int, context_assessment_id: int
) -> None:
    executor = CountingExecutor()
    request = make_request()
    trusted = TrustedAuthorizationContext(
        target_application_id=context_target_id,
        assessment_id=context_assessment_id,
        scope=normalize_target_url(request.target_url),
    )
    with pytest.raises(ScopeDenied):
        asyncio.run(
            ExecutionRunner(executor).run(request, authorization_context=trusted)
        )
    assert executor.calls == 0


def test_runner_converts_typed_executor_failure_to_safe_terminal_result() -> None:
    request = make_request()
    result = asyncio.run(
        ExecutionRunner(TypedFailureExecutor()).run(
            request,
            authorization_context=_trusted_context(request),
        )
    )

    assert result.status == ExecutionStatus.FAILED
    assert result.error is not None
    assert result.error.code == ExecutionErrorCode.EXECUTOR_FAILED
    assert result.error.safe_message == "The execution stage failed."


def test_runner_sanitizes_unexpected_executor_exception(caplog) -> None:
    caplog.set_level(logging.INFO, logger="app.execution")
    request = make_request("https://example.test/path?token=private-query")
    result = asyncio.run(
        ExecutionRunner(UnexpectedFailureExecutor()).run(
            request,
            authorization_context=_trusted_context(request),
        )
    )

    assert result.status == ExecutionStatus.FAILED
    assert result.error is not None
    assert result.error.code == ExecutionErrorCode.INTERNAL_ERROR
    assert result.error.safe_message == "The execution failed unexpectedly."
    assert "private query" not in caplog.text
    assert "private-query" not in caplog.text
    assert "do-not-log" not in caplog.text
    failed_event = next(
        record for record in caplog.records if getattr(record, "execution_event", None) == "execution_failed"
    )
    assert failed_event.error_code == ExecutionErrorCode.INTERNAL_ERROR.value


def test_runner_returns_timed_out_terminal_result() -> None:
    request = make_request(timeout_seconds=0.01)
    result = asyncio.run(
        ExecutionRunner(SlowExecutor()).run(
            request,
            authorization_context=_trusted_context(request),
        )
    )

    assert result.status == ExecutionStatus.TIMED_OUT
    assert result.error is not None
    assert result.error.code == ExecutionErrorCode.TIMED_OUT
    assert result.finished_at >= result.started_at


def test_runner_timeout_cancels_cooperative_executor_without_lingering_work() -> None:
    request = make_request(timeout_seconds=0.01)
    executor = CooperativeExecutor()
    result = asyncio.run(
        ExecutionRunner(executor).run(
            request,
            authorization_context=_trusted_context(request),
        )
    )

    assert result.status == ExecutionStatus.TIMED_OUT
    assert result.error is not None
    assert result.error.code == ExecutionErrorCode.TIMED_OUT
    assert result.status in {
        ExecutionStatus.COMPLETED,
        ExecutionStatus.FAILED,
        ExecutionStatus.TIMED_OUT,
    }
    assert executor.cancelled
    assert not executor.running


def test_executor_timeout_error_is_a_sanitized_failure_not_runner_timeout(caplog) -> None:
    caplog.set_level(logging.INFO, logger="app.execution")
    request = make_request()
    result = asyncio.run(
        ExecutionRunner(TimeoutErrorExecutor()).run(
            request,
            authorization_context=_trusted_context(request),
        )
    )

    assert result.status == ExecutionStatus.FAILED
    assert result.status != ExecutionStatus.TIMED_OUT
    assert result.error is not None
    assert result.error.code == ExecutionErrorCode.EXECUTOR_FAILED
    assert "private executor detail" not in result.error.safe_message
    assert "private executor detail" not in caplog.text


def test_result_data_accepts_json_primitives_and_recursively_freezes_containers() -> None:
    output = ExecutorOutput(
        data={
            "outcome": "ok",
            "count": 2,
            "nested": {
                "enabled": True,
                "items": [None, False, 1, 2.5, "ready"],
            },
        }
    )
    request = make_request()
    result = asyncio.run(
        ExecutionRunner(CountingExecutor(output)).run(
            request,
            authorization_context=_trusted_context(request),
        )
    )

    assert result.status == ExecutionStatus.COMPLETED
    assert result.data["outcome"] == "ok"
    assert result.data["count"] == 2
    nested = result.data["nested"]
    assert nested["enabled"] is True
    assert nested["items"] == (None, False, 1, 2.5, "ready")
    with pytest.raises(TypeError):
        nested["enabled"] = False
    with pytest.raises(TypeError):
        nested["items"][0] = "changed"


@pytest.mark.parametrize(
    "value",
    [
        RuntimeError("private exception detail"),
        object(),
        UnsupportedPayload(),
        "https://example.test/raw-payload",
        "SECRET...",
        "x" * 65,
    ],
)
def test_result_data_rejects_unsupported_objects_and_free_form_payloads(value) -> None:
    with pytest.raises(ValueError):
        ExecutorOutput(data={"outcome": value})


def test_runner_rejects_executor_data_outside_stage_allowlist() -> None:
    request = make_request()
    executor = CountingExecutor(ExecutorOutput(data={"unexpected": "value"}))

    result = asyncio.run(
        ExecutionRunner(executor).run(
            request,
            authorization_context=_trusted_context(request),
        )
    )

    assert result.status == ExecutionStatus.FAILED
    assert result.error is not None
    assert result.error.code == ExecutionErrorCode.INVALID_EXECUTOR_OUTPUT
    assert not result.data


def test_runner_rejects_invalid_target_without_creating_execution() -> None:
    executor = CountingExecutor()
    request = make_request("file:///etc/passwd")

    with pytest.raises(ExecutionRejected) as caught:
        asyncio.run(
            ExecutionRunner(executor).run(
                request,
                authorization_context=_trusted_context(
                    request, normalize_target_url("https://example.test/")
                ),
            )
        )

    assert caught.value.error.code == ExecutionErrorCode.INVALID_TARGET
    assert executor.calls == 0


def test_runner_enforces_configured_maximum_timeout() -> None:
    executor = CountingExecutor()
    request = make_request(timeout_seconds=0.1)

    with pytest.raises(ExecutionRejected) as caught:
        asyncio.run(
            ExecutionRunner(executor, max_timeout_seconds=0.05).run(
                request,
                authorization_context=_trusted_context(
                    request, normalize_target_url("https://example.test/path")
                ),
            )
        )

    assert caught.value.error.code == ExecutionErrorCode.INVALID_REQUEST
    assert executor.calls == 0


def test_request_and_result_contracts_are_immutable_and_terminal() -> None:
    request = make_request()
    with pytest.raises(FrozenInstanceError):
        request.assessment_id = 3

    with pytest.raises(ValueError):
        now = datetime.now(timezone.utc)
        ExecutionResult(
            execution_id=uuid4(),
            assessment_id=1,
            target_id=1,
            stage=STAGE,
            status=ExecutionStatus.RUNNING,
            started_at=now,
            finished_at=now,
            duration_ms=0,
        )


def test_scope_policy_implementation_is_explicitly_default_deny() -> None:
    request = make_request()
    target = normalize_target_url(request.target_url)

    with pytest.raises(ScopeDenied):
        DefaultDenyScopePolicy().authorize(
            target,
            None,
            target_application_id=request.target_id,
            assessment_id=request.assessment_id,
        )
