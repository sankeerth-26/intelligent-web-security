"""Derive assessment-bound grants from stored records and internal approvals."""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy.orm import Session

from app.execution.target import (
    TargetNormalizationError,
    normalize_target_url,
)
from app.models import Assessment, TargetApplication

if TYPE_CHECKING:
    from app.reconnaissance.policy import AuthorizationPolicy

from .contracts import (
    ApprovalRecordStore,
    AuthorizationGrantDenied,
    DerivedAssessmentGrant,
    ManualApprovalRecord,
    QueryPolicy,
)


_SAFE_REFERENCE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_MAX_APPROVAL_STATEMENT_LENGTH = 2000


def _is_utc(value: object) -> bool:
    return (
        isinstance(value, datetime)
        and value.tzinfo is not None
        and value.utcoffset() == timezone.utc.utcoffset(value)
    )


class AssessmentGrantProvider:
    """Load ORM target/assessment rows and derive a grant or deny.

    The approval store is injected and should remain test-only in this milestone.
    No API route, persistent approval store, resolver, or network transport is
    provided here.
    """

    def __init__(
        self,
        session: Session,
        approval_store: ApprovalRecordStore,
        *,
        clock: Callable[[], datetime] | None = None,
        authorization_policy: AuthorizationPolicy | None = None,
    ) -> None:
        self._session = session
        self._approval_store = approval_store
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        if authorization_policy is None:
            # Lazy import avoids a package cycle: reconnaissance owns policy
            # application, while this provider can still reuse that validator.
            from app.reconnaissance.policy import AuthorizationPolicy

            authorization_policy = AuthorizationPolicy()
        self._authorization_policy = authorization_policy

    def derive(
        self,
        *,
        target_application_id: int,
        assessment_id: int,
        approval_id: str,
    ) -> DerivedAssessmentGrant:
        """Derive a current grant only after validating stored state and record."""
        try:
            return self._derive(
                target_application_id=target_application_id,
                assessment_id=assessment_id,
                approval_id=approval_id,
            )
        except AuthorizationGrantDenied:
            raise
        except Exception:
            # Database/store failures and malformed records fail closed without
            # exposing their contents or exception text to the caller.
            raise AuthorizationGrantDenied() from None

    def _derive(
        self,
        *,
        target_application_id: int,
        assessment_id: int,
        approval_id: str,
    ) -> DerivedAssessmentGrant:
        if (
            type(target_application_id) is not int
            or target_application_id <= 0
            or type(assessment_id) is not int
            or assessment_id <= 0
            or not isinstance(approval_id, str)
            or not _SAFE_REFERENCE.fullmatch(approval_id)
        ):
            raise AuthorizationGrantDenied()

        # Refresh identity-map values so a previously loaded ORM object cannot
        # leave the grant bound to an obsolete assessment state or target URL.
        assessment = self._session.get(
            Assessment, assessment_id, populate_existing=True
        )
        target = self._session.get(
            TargetApplication, target_application_id, populate_existing=True
        )
        if (
            assessment is None
            or target is None
            or assessment.target_application_id != target_application_id
            or assessment.status != "running"
        ):
            raise AuthorizationGrantDenied()

        record = self._approval_store.get(approval_id)
        if not isinstance(record, ManualApprovalRecord):
            raise AuthorizationGrantDenied()
        if (
            record.approval_id != approval_id
            or type(record.target_application_id) is not int
            or record.target_application_id <= 0
            or type(record.assessment_id) is not int
            or record.assessment_id <= 0
            or record.target_application_id != target_application_id
            or record.assessment_id != assessment_id
            or not isinstance(record.approval_statement, str)
            or not record.approval_statement.strip()
            or len(record.approval_statement) > _MAX_APPROVAL_STATEMENT_LENGTH
            or not isinstance(record.audit_reference, str)
            or not _SAFE_REFERENCE.fullmatch(record.audit_reference)
            or not _is_utc(record.issued_at)
            or not _is_utc(record.expires_at)
            or record.issued_at >= record.expires_at
        ):
            raise AuthorizationGrantDenied()
        if record.revoked_at is not None:
            if not _is_utc(record.revoked_at) or record.revoked_at < record.issued_at:
                raise AuthorizationGrantDenied()
            raise AuthorizationGrantDenied()

        now = self._clock()
        if not _is_utc(now) or record.issued_at > now or record.expires_at <= now:
            raise AuthorizationGrantDenied()

        try:
            stored_target = normalize_target_url(target.base_url)
            query_policy = QueryPolicy(record.query_policy)
        except (TargetNormalizationError, TypeError, ValueError):
            raise AuthorizationGrantDenied() from None

        # Approval origin must already be normalized and match the current
        # stored URL exactly, including effective port.
        if (
            record.approved_scheme != stored_target.scheme
            or record.approved_hostname != stored_target.hostname
            or type(record.approved_port) is not int
            or record.approved_port != stored_target.effective_port
        ):
            raise AuthorizationGrantDenied()

        grant = DerivedAssessmentGrant(
            approval_id=record.approval_id,
            target_application_id=target_application_id,
            assessment_id=assessment_id,
            target=stored_target,
            allowed_path_prefix=record.allowed_path_prefix,
            query_policy=query_policy,
            derived_at=now,
            issued_at=record.issued_at,
            expires_at=record.expires_at,
            audit_reference=record.audit_reference,
        )
        try:
            self._authorization_policy.authorize(
                stored_target,
                grant,
                target_application_id=target_application_id,
                assessment_id=assessment_id,
                now=now,
            )
        except Exception as exc:
            scope_denied = (
                getattr(getattr(exc, "code", None), "value", None)
                == "scope_denied"
            )
            if scope_denied:
                raise AuthorizationGrantDenied(scope_denied=True) from None
            raise AuthorizationGrantDenied() from None
        return grant
