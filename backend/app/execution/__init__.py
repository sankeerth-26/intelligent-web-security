"""Internal, offline-first execution foundation.

This package defines contracts and coordination only. It contains no target
transport, scanner, or public API integration.
"""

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
    InvalidExecutionTransition,
    StageDefinition,
    transition_execution_status,
)
from .runner import ExecutionRunner
from .scope import (
    DefaultDenyScopePolicy,
    ScopeDenied,
    TrustedAuthorizationContext,
)
from .target import NormalizedTarget, TargetNormalizationError, normalize_target_url

__all__ = [
    "DefaultDenyScopePolicy",
    "ExecutionContext",
    "ExecutionError",
    "ExecutionErrorCode",
    "ExecutionFailure",
    "ExecutionRequest",
    "ExecutionRejected",
    "ExecutionResult",
    "ExecutionRunner",
    "ExecutionStatus",
    "ExecutorOutput",
    "InvalidExecutionTransition",
    "NormalizedTarget",
    "ScopeDenied",
    "StageDefinition",
    "TargetNormalizationError",
    "TrustedAuthorizationContext",
    "normalize_target_url",
    "transition_execution_status",
]
