"""Bounded in-process coordinator for injected offline test executors."""

from __future__ import annotations

import asyncio
import logging
import math
import time
from datetime import datetime, timezone
from typing import Protocol
from uuid import UUID, uuid4

from .contracts import (
    ExecutionContext,
    ExecutionError,
    ExecutionErrorCode,
    ExecutionFailure,
    ExecutionRequest,
    ExecutionRejected,
    ExecutionResult,
    ExecutionStatus,
    ExecutorOutput,
    StageDefinition,
    TrustedAuthorizationContext,
    transition_execution_status,
)
from .scope import DefaultDenyScopePolicy, ScopePolicy
from .target import TargetNormalizationError, normalize_target_url


logger = logging.getLogger("app.execution")
DEFAULT_MAX_TIMEOUT_SECONDS = 30.0


class Executor(Protocol):
    async def execute(self, context: ExecutionContext) -> ExecutorOutput: ...


class ExecutionRunner:
    """Run one injected stage under a bounded timeout and trusted scope policy.

    No executor is registered by this package. The runner is internal and must
    be supplied a local fake executor for this milestone. Python timeouts here
    provide result semantics, not isolation or a security sandbox.
    """

    def __init__(
        self,
        executor: Executor,
        *,
        scope_policy: ScopePolicy | None = None,
        max_timeout_seconds: float = DEFAULT_MAX_TIMEOUT_SECONDS,
    ) -> None:
        if not math.isfinite(max_timeout_seconds) or max_timeout_seconds <= 0:
            raise ValueError("Maximum timeout must be a finite positive number.")
        self._executor = executor
        self._scope_policy = scope_policy or DefaultDenyScopePolicy()
        self._max_timeout_seconds = max_timeout_seconds

    async def run(
        self,
        request: ExecutionRequest,
        *,
        authorization_context: TrustedAuthorizationContext | None = None,
    ) -> ExecutionResult:
        """Validate and execute one stage, returning a safe terminal result.

        Request, target, and scope rejections occur before an execution starts
        and raise ``ExecutionRejected``. Executor failures become terminal,
        sanitized ``ExecutionResult`` values.
        """
        if request.timeout_seconds > self._max_timeout_seconds:
            raise ExecutionRejected(ExecutionErrorCode.INVALID_REQUEST)

        try:
            target = normalize_target_url(request.target_url)
        except TargetNormalizationError as exc:
            raise ExecutionRejected(ExecutionErrorCode.INVALID_TARGET) from exc

        self._scope_policy.authorize(
            target,
            authorization_context,
            target_application_id=request.target_id,
            assessment_id=request.assessment_id,
        )

        execution_id = uuid4()
        correlation_id = request.correlation_id or str(uuid4())
        started_at = datetime.now(timezone.utc)
        started_monotonic = time.monotonic()
        context = ExecutionContext(
            execution_id=execution_id,
            assessment_id=request.assessment_id,
            target_id=request.target_id,
            stage=request.stage,
            target=target,
            started_at=started_at,
            deadline_monotonic=started_monotonic + request.timeout_seconds,
            timeout_seconds=request.timeout_seconds,
            correlation_id=correlation_id,
        )

        current = transition_execution_status(
            ExecutionStatus.CREATED, ExecutionStatus.RUNNING
        )
        _emit_event(
            "execution_started",
            execution_id=execution_id,
            assessment_id=request.assessment_id,
            target_id=request.target_id,
            stage=request.stage,
            correlation_id=correlation_id,
            status=current,
        )

        output: ExecutorOutput | None = None
        error: ExecutionError | None = None
        deadline = asyncio.timeout(request.timeout_seconds)
        try:
            async with deadline:
                output = await self._executor.execute(context)
            if deadline.expired():
                status = transition_execution_status(current, ExecutionStatus.TIMED_OUT)
                error = ExecutionError(ExecutionErrorCode.TIMED_OUT)
            else:
                if not isinstance(output, ExecutorOutput):
                    raise ValueError("Executor output has an invalid type.")
                if not set(output.data).issubset(request.stage.allowed_data_keys):
                    raise ValueError("Executor output contains a non-allowlisted key.")
                status = transition_execution_status(
                    current, ExecutionStatus.COMPLETED
                )
        except TimeoutError:
            if deadline.expired():
                status = transition_execution_status(current, ExecutionStatus.TIMED_OUT)
                error = ExecutionError(ExecutionErrorCode.TIMED_OUT)
            else:
                status = transition_execution_status(current, ExecutionStatus.FAILED)
                error = ExecutionError(ExecutionErrorCode.EXECUTOR_FAILED)
        except ExecutionFailure as exc:
            status = transition_execution_status(current, ExecutionStatus.FAILED)
            error = ExecutionError(exc.code)
        except Exception:
            status = transition_execution_status(current, ExecutionStatus.FAILED)
            error = ExecutionError(
                ExecutionErrorCode.INVALID_EXECUTOR_OUTPUT
                if output is not None
                else ExecutionErrorCode.INTERNAL_ERROR
            )

        finished_at = datetime.now(timezone.utc)
        duration_ms = max(0, int((time.monotonic() - started_monotonic) * 1000))
        warnings = output.warnings if output is not None and error is None else ()
        data = output.data if output is not None and error is None else {}
        result = ExecutionResult(
            execution_id=execution_id,
            assessment_id=request.assessment_id,
            target_id=request.target_id,
            stage=request.stage,
            status=status,
            started_at=started_at,
            finished_at=finished_at,
            duration_ms=duration_ms,
            warnings=warnings,
            error=error,
            data=data,
        )
        event = {
            ExecutionStatus.COMPLETED: "execution_completed",
            ExecutionStatus.FAILED: "execution_failed",
            ExecutionStatus.TIMED_OUT: "execution_timed_out",
        }[status]
        _emit_event(
            event,
            execution_id=execution_id,
            assessment_id=request.assessment_id,
            target_id=request.target_id,
            stage=request.stage,
            correlation_id=correlation_id,
            status=status,
            duration_ms=duration_ms,
            error_code=error.code if error is not None else None,
        )
        return result


def _emit_event(
    event: str,
    *,
    execution_id: UUID,
    assessment_id: int,
    target_id: int,
    stage: StageDefinition,
    correlation_id: str,
    status: ExecutionStatus,
    duration_ms: int | None = None,
    error_code: ExecutionErrorCode | None = None,
) -> None:
    """Emit structured LogRecord fields without target or exception data."""
    logger.info(
        event,
        extra={
            "execution_event": event,
            "execution_id": str(execution_id),
            "assessment_id": assessment_id,
            "target_id": target_id,
            "stage": stage.name,
            "stage_version": stage.version,
            "event_timestamp": datetime.now(timezone.utc).isoformat(),
            "status": status.value,
            "correlation_id": correlation_id,
            "duration_ms": duration_ms,
            "error_code": error_code.value if error_code is not None else None,
        },
    )
