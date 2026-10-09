"""Immutable types shared by the internal execution coordinator."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Mapping, TypeAlias
from uuid import UUID

from .target import NormalizedTarget


class ExecutionStatus(StrEnum):
    CREATED = "created"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


class ExecutionErrorCode(StrEnum):
    INVALID_REQUEST = "invalid_request"
    INVALID_TARGET = "invalid_target"
    SCOPE_DENIED = "scope_denied"
    EXECUTOR_FAILED = "executor_failed"
    INVALID_EXECUTOR_OUTPUT = "invalid_executor_output"
    TIMED_OUT = "timed_out"
    INTERNAL_ERROR = "internal_error"


_SAFE_MESSAGES = {
    ExecutionErrorCode.INVALID_REQUEST: "The execution request is invalid.",
    ExecutionErrorCode.INVALID_TARGET: "The target URL is invalid for execution.",
    ExecutionErrorCode.SCOPE_DENIED: "The requested target is outside the approved scope.",
    ExecutionErrorCode.EXECUTOR_FAILED: "The execution stage failed.",
    ExecutionErrorCode.INVALID_EXECUTOR_OUTPUT: "The execution stage returned an invalid result.",
    ExecutionErrorCode.TIMED_OUT: "The execution exceeded its configured time limit.",
    ExecutionErrorCode.INTERNAL_ERROR: "The execution failed unexpectedly.",
}


class InvalidExecutionTransition(ValueError):
    """Raised when an execution attempts a state transition not in the model."""


_ALLOWED_TRANSITIONS = {
    ExecutionStatus.CREATED: frozenset({ExecutionStatus.RUNNING}),
    ExecutionStatus.RUNNING: frozenset(
        {
            ExecutionStatus.COMPLETED,
            ExecutionStatus.FAILED,
            ExecutionStatus.TIMED_OUT,
        }
    ),
    ExecutionStatus.COMPLETED: frozenset(),
    ExecutionStatus.FAILED: frozenset(),
    ExecutionStatus.TIMED_OUT: frozenset(),
}


def transition_execution_status(
    current: ExecutionStatus, requested: ExecutionStatus
) -> ExecutionStatus:
    """Return the requested state or reject an invalid transition."""
    if requested not in _ALLOWED_TRANSITIONS[current]:
        raise InvalidExecutionTransition(
            f"Cannot transition execution from {current.value} to {requested.value}."
        )
    return requested


@dataclass(frozen=True, slots=True)
class ExecutionError:
    """Safe error value; messages are fixed and never contain exception text."""

    code: ExecutionErrorCode

    def __post_init__(self) -> None:
        object.__setattr__(self, "code", ExecutionErrorCode(self.code))

    @property
    def safe_message(self) -> str:
        return _SAFE_MESSAGES[self.code]


class ExecutionRejected(Exception):
    """Typed pre-execution rejection; no executor has been invoked."""

    def __init__(self, code: ExecutionErrorCode) -> None:
        self.error = ExecutionError(code)
        super().__init__(self.error.safe_message)


class ExecutionFailure(Exception):
    """Known executor failure without a caller-controlled error message."""

    def __init__(self) -> None:
        self.code = ExecutionErrorCode.EXECUTOR_FAILED
        super().__init__(_SAFE_MESSAGES[self.code])


_SAFE_TOKEN = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$", re.IGNORECASE)
_SAFE_CORRELATION_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


@dataclass(frozen=True, slots=True)
class StageDefinition:
    """Trusted stage metadata and its allowlist of result data keys."""

    name: str
    version: str
    allowed_data_keys: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not _SAFE_TOKEN.fullmatch(self.name) or not _SAFE_TOKEN.fullmatch(
            self.version
        ):
            raise ValueError("Stage name and version must be safe identifiers.")
        if any(not _SAFE_TOKEN.fullmatch(key) for key in self.allowed_data_keys):
            raise ValueError("Stage result keys must be safe identifiers.")
        object.__setattr__(self, "allowed_data_keys", frozenset(self.allowed_data_keys))


@dataclass(frozen=True, slots=True)
class ExecutionRequest:
    """Validated input for one internal execution attempt."""

    assessment_id: int
    target_id: int
    target_url: str = field(repr=False)
    stage: StageDefinition
    timeout_seconds: float = 10.0
    correlation_id: str | None = None

    def __post_init__(self) -> None:
        if self.assessment_id <= 0 or self.target_id <= 0:
            raise ValueError("Assessment and target IDs must be positive.")
        if not isinstance(self.target_url, str) or not self.target_url:
            raise ValueError("A target URL is required.")
        if not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise ValueError("Timeout must be a finite positive number.")
        if self.correlation_id is not None and not _SAFE_CORRELATION_ID.fullmatch(
            self.correlation_id
        ):
            raise ValueError("Correlation ID must be a safe identifier.")


@dataclass(frozen=True, slots=True)
class TrustedAuthorizationContext:
    """Identity-bound scope supplied by an internal grant provider.

    The context is not unforgeable and does not prove identity or consent.
    Application wiring must source it from the internal grant provider; it is
    never accepted from an HTTP request body.
    """

    target_application_id: int
    assessment_id: int
    scope: NormalizedTarget = field(repr=False)

    def __post_init__(self) -> None:
        if (
            type(self.target_application_id) is not int
            or self.target_application_id <= 0
            or type(self.assessment_id) is not int
            or self.assessment_id <= 0
        ):
            raise ValueError("Trusted authorization IDs must be positive integers.")
        if not isinstance(self.scope, NormalizedTarget):
            raise ValueError("Trusted authorization requires a normalized target.")


JSONScalar: TypeAlias = None | bool | int | float | str
JSONValue: TypeAlias = JSONScalar | tuple["JSONValue", ...] | Mapping[str, "JSONValue"]

# Result strings are machine-readable tokens rather than free-form payloads.
# This is a structural contract, not content-level secret detection.
_SAFE_DATA_TOKEN = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


def _freeze_json(value: object) -> JSONValue:
    if value is None or type(value) in (bool, int):
        return value
    if type(value) is str:
        if not _SAFE_DATA_TOKEN.fullmatch(value):
            raise ValueError("Execution strings must be bounded machine-readable tokens.")
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("Execution data must contain finite JSON numbers.")
        return value
    if type(value) is dict or isinstance(value, MappingProxyType):
        if not all(isinstance(key, str) for key in value):
            raise ValueError("Execution data keys must be strings.")
        if any(not _SAFE_DATA_TOKEN.fullmatch(key) for key in value):
            raise ValueError("Execution data keys must be safe machine-readable tokens.")
        return MappingProxyType({key: _freeze_json(item) for key, item in value.items()})
    if type(value) in (list, tuple):
        return tuple(_freeze_json(item) for item in value)
    raise ValueError("Execution data must contain JSON-compatible values.")


def _freeze_data(data: Mapping[str, object]) -> Mapping[str, JSONValue]:
    frozen = _freeze_json(data)
    if not isinstance(frozen, Mapping):
        raise ValueError("Execution data must be a mapping.")
    return frozen


def _validate_warning_codes(warnings: tuple[str, ...]) -> tuple[str, ...]:
    normalized = tuple(warnings)
    if any(not _SAFE_DATA_TOKEN.fullmatch(item) for item in normalized):
        raise ValueError("Warnings must be safe codes, not free-form messages.")
    return normalized


@dataclass(frozen=True, slots=True)
class ExecutorOutput:
    """Structured data with token strings; this does not detect secrets in content.

    Free-form text, URLs, exception messages, and arbitrary Python objects are
    outside the result contract. Content-level secret detection is out of scope.
    """

    data: Mapping[str, object] = field(default_factory=dict, repr=False)
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "data", _freeze_data(self.data))
        object.__setattr__(self, "warnings", _validate_warning_codes(self.warnings))


@dataclass(frozen=True, slots=True)
class ExecutionContext:
    execution_id: UUID
    assessment_id: int
    target_id: int
    stage: StageDefinition
    target: NormalizedTarget = field(repr=False)
    started_at: datetime
    deadline_monotonic: float
    timeout_seconds: float
    correlation_id: str


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    execution_id: UUID
    assessment_id: int
    target_id: int
    stage: StageDefinition
    status: ExecutionStatus
    started_at: datetime
    finished_at: datetime
    duration_ms: int
    warnings: tuple[str, ...] = ()
    error: ExecutionError | None = None
    data: Mapping[str, object] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "status", ExecutionStatus(self.status))
        if self.status not in {
            ExecutionStatus.COMPLETED,
            ExecutionStatus.FAILED,
            ExecutionStatus.TIMED_OUT,
        }:
            raise ValueError("Execution results must have a terminal status.")
        for value in (self.started_at, self.finished_at):
            if value.tzinfo is None or value.utcoffset() != timezone.utc.utcoffset(value):
                raise ValueError("Execution timestamps must be timezone-aware UTC.")
        if self.finished_at < self.started_at or self.duration_ms < 0:
            raise ValueError("Execution result timing is invalid.")
        if self.status == ExecutionStatus.COMPLETED and self.error is not None:
            raise ValueError("Completed executions cannot contain an error.")
        if self.status != ExecutionStatus.COMPLETED and self.error is None:
            raise ValueError("Failed executions require a safe error.")
        object.__setattr__(self, "warnings", _validate_warning_codes(self.warnings))
        frozen_data = _freeze_data(self.data)
        if not set(frozen_data).issubset(self.stage.allowed_data_keys):
            raise ValueError("Execution result contains a non-allowlisted key.")
        object.__setattr__(self, "data", frozen_data)
