"""Immutable internal manual-approval and assessment-grant contracts."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from app.execution.target import NormalizedTarget


class QueryPolicy(StrEnum):
    """Initial explicit query policy. Non-empty query strings are denied."""

    DENY_NON_EMPTY = "deny_non_empty"


@dataclass(frozen=True, slots=True)
class ManualApprovalRecord:
    """A manually entered assertion; it is not verified identity or consent."""

    approval_id: str
    target_application_id: int
    assessment_id: int
    approved_scheme: str
    approved_hostname: str
    approved_port: int
    allowed_path_prefix: str
    query_policy: QueryPolicy | str
    issued_at: datetime
    expires_at: datetime
    approval_statement: str = field(repr=False)
    audit_reference: str
    revoked_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class DerivedAssessmentGrant:
    """Provider-derived scope bound to one stored target and assessment.

    Direct construction is possible in Python and does not establish trust.
    Application code must obtain this value from AssessmentGrantProvider.
    """

    approval_id: str
    target_application_id: int
    assessment_id: int
    target: NormalizedTarget = field(repr=False)
    allowed_path_prefix: str
    query_policy: QueryPolicy
    derived_at: datetime
    issued_at: datetime
    expires_at: datetime
    audit_reference: str


class ApprovalRecordStore(Protocol):
    """Lookup contract; the approved milestone uses test-only in-memory stores."""

    def get(self, approval_id: str) -> ManualApprovalRecord | None: ...


class AuthorizationGrantDenied(Exception):
    """Safe fail-closed error with no approval or target data in its message."""

    def __init__(self, *, scope_denied: bool = False) -> None:
        self.scope_denied = scope_denied
        super().__init__("Authorization grant denied.")
