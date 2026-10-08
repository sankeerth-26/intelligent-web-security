"""Offline reconnaissance contracts and fake-transport execution foundation.

This package performs no network activity. A real transport is intentionally
not provided; connection-time destination enforcement is required before one
can be added.
"""

from .contracts import (
    ALLOWED_METADATA_HEADERS,
    DEFAULT_LIMITS,
    ReconErrorCode,
    ReconnaissanceRequest,
    ReconnaissanceResult,
    ReconnaissanceTransportError,
    ReconnaissanceWarningCode,
    RequestBudget,
    RequestLimits,
    TrustedReconnaissanceAuthorization,
    TransportResponse,
)
from .executor import ReconnaissanceExecutor
from .policy import (
    AuthorizationPolicy,
    DestinationSafetyPolicy,
    ReconnaissancePolicyError,
)
from .transport import FakeReconnaissanceTransport, ReconnaissanceTransport

__all__ = [
    "ALLOWED_METADATA_HEADERS",
    "AuthorizationPolicy",
    "DEFAULT_LIMITS",
    "DestinationSafetyPolicy",
    "FakeReconnaissanceTransport",
    "ReconErrorCode",
    "ReconnaissanceExecutor",
    "ReconnaissancePolicyError",
    "ReconnaissanceRequest",
    "ReconnaissanceResult",
    "ReconnaissanceTransport",
    "ReconnaissanceTransportError",
    "ReconnaissanceWarningCode",
    "RequestBudget",
    "RequestLimits",
    "TransportResponse",
    "TrustedReconnaissanceAuthorization",
]
