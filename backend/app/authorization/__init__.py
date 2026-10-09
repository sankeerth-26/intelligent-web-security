"""Internal approval and derived-grant contracts.

This package does not authenticate an operator or verify target ownership.
"""

from .contracts import (
    ApprovalRecordStore,
    AuthorizationGrantDenied,
    DerivedAssessmentGrant,
    ManualApprovalRecord,
    QueryPolicy,
)
__all__ = [
    "ApprovalRecordStore",
    "AuthorizationGrantDenied",
    "DerivedAssessmentGrant",
    "ManualApprovalRecord",
    "QueryPolicy",
]
