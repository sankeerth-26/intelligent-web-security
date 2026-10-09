"""Default-deny scope policy for internal execution callers."""

from __future__ import annotations

from typing import Protocol

from .contracts import ExecutionErrorCode, ExecutionRejected, TrustedAuthorizationContext
from .target import NormalizedTarget


class ScopeDenied(ExecutionRejected):
    """Raised before executor invocation when trusted scope is absent/mismatched."""

    def __init__(self) -> None:
        super().__init__(ExecutionErrorCode.SCOPE_DENIED)


class ScopePolicy(Protocol):
    def authorize(
        self,
        target: NormalizedTarget,
        context: TrustedAuthorizationContext | None,
        *,
        target_application_id: int,
        assessment_id: int,
    ) -> None: ...


class DefaultDenyScopePolicy:
    """Approve only an exact normalized scope provided by a trusted caller.

    The context is deliberately absent from ``ExecutionRequest`` and from all
    public API schemas. Trust comes from the internal injection point, not from
    construction of this Python value by an arbitrary client.
    """

    def authorize(
        self,
        target: NormalizedTarget,
        context: TrustedAuthorizationContext | None,
        *,
        target_application_id: int,
        assessment_id: int,
    ) -> None:
        if (
            context is None
            or context.target_application_id != target_application_id
            or context.assessment_id != assessment_id
            or context.scope.scope_key() != target.scope_key()
        ):
            raise ScopeDenied()
