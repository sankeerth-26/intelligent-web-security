"""Offline reconnaissance contracts and fake-transport execution foundation.

Nothing exported here performs network activity. ``lab_transport`` is the only
module that can, for one configured loopback address, and it is not exported.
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
    TransportResponse,
)
from .executor import ReconnaissanceExecutor
from .policy import (
    AuthorizationPolicy,
    DestinationSafetyPolicy,
    ReconnaissancePolicyError,
)
from .transport import (
    AddressResolver,
    FakeReconnaissanceTransport,
    ReconnaissanceTransport,
)

__all__ = [
    "ALLOWED_METADATA_HEADERS",
    "AddressResolver",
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
]
