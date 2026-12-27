"""Immutable, metadata-only contracts for the offline 2B-1 foundation."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Mapping, TypeAlias
from uuid import UUID

from app.authorization.contracts import DerivedAssessmentGrant
from app.execution.contracts import ExecutionStatus
from app.execution.target import NormalizedTarget
from app.execution_mode import ExecutionMode
from app.simulated_probes import ProbeEvidence


SCHEMA_VERSION = "1"
MAX_REQUESTS = 1
# Local lab runs only. Every other assessment keeps the limit of one request.
MAX_LAB_REQUESTS = 10
MAX_REDIRECTS = 0
MAX_DISCOVERED_URLS = 0
MAX_CRAWL_DEPTH = 0
MAX_CONCURRENT_REQUESTS = 1
MAX_RESPONSE_BYTES = 256 * 1024
MAX_EXECUTION_SECONDS = 30.0

ALLOWED_METADATA_HEADERS = frozenset(
    {
        "content-security-policy",
        "content-type",
        "permissions-policy",
        "referrer-policy",
        "server",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
    }
)

# Header values the detection rules evaluate. They are held in memory for one
# analysis only and are never persisted, logged, or returned by the API.
EVALUATED_SECURITY_HEADERS = frozenset(
    {
        "content-security-policy",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
    }
)

_SAFE_TOKEN = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_HEADER_NAME = re.compile(r"^[a-z0-9!#$%&'*+.^_`|~-]{1,128}$")
_MIME_TYPE = re.compile(r"^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$")


class ReconErrorCode(StrEnum):
    INVALID_REQUEST = "invalid_request"
    AUTHORIZATION_DENIED = "authorization_denied"
    SCOPE_DENIED = "scope_denied"
    UNSAFE_DESTINATION = "unsafe_destination"
    REQUEST_BUDGET_EXHAUSTED = "request_budget_exhausted"
    RESPONSE_TOO_LARGE = "response_too_large"
    INVALID_RESPONSE_METADATA = "invalid_response_metadata"
    TRANSPORT_ERROR = "transport_error"
    TIMED_OUT = "timed_out"
    INTERNAL_ERROR = "internal_error"
    # Local lab runs only.
    LAB_UNREACHABLE = "lab_unreachable"
    TARGET_NOT_RECOGNIZED = "target_not_recognized"
    AUTHORIZATION_EXPIRED = "authorization_expired"
    CANCELLED = "cancelled"


class ReconnaissanceWarningCode(StrEnum):
    HTTP_ERROR_STATUS = "http_error_status"
    REDIRECT_NOT_FOLLOWED = "redirect_not_followed"


class ReconnaissancePolicyError(ValueError):
    """Safe policy failure represented only by a stable code."""

    def __init__(self, code: ReconErrorCode) -> None:
        self.code = ReconErrorCode(code)
        super().__init__(self.code.value)


class ReconnaissanceTransportError(Exception):
    """Transport failure with a safe code and no caller-controlled message."""

    def __init__(self, code: ReconErrorCode = ReconErrorCode.TRANSPORT_ERROR) -> None:
        self.code = ReconErrorCode(code)
        super().__init__(self.code.value)


@dataclass(frozen=True, slots=True)
class RequestLimits:
    """Fixed initial request budget; no crawling or redirects are supported."""

    max_requests: int = MAX_REQUESTS
    max_redirects: int = MAX_REDIRECTS
    max_discovered_urls: int = MAX_DISCOVERED_URLS
    max_crawl_depth: int = MAX_CRAWL_DEPTH
    max_concurrent_requests: int = MAX_CONCURRENT_REQUESTS
    max_response_bytes: int = MAX_RESPONSE_BYTES

    def __post_init__(self) -> None:
        if (
            self.max_requests != MAX_REQUESTS
            or self.max_redirects != MAX_REDIRECTS
            or self.max_discovered_urls != MAX_DISCOVERED_URLS
            or self.max_crawl_depth != MAX_CRAWL_DEPTH
            or self.max_concurrent_requests != MAX_CONCURRENT_REQUESTS
            or not 1 <= self.max_response_bytes <= MAX_RESPONSE_BYTES
        ):
            raise ValueError("Reconnaissance limits exceed the approved 2B-1 budget.")


DEFAULT_LIMITS = RequestLimits()


class RequestBudget:
    """Small in-memory counter that allows one request and rejects the next."""

    __slots__ = ("_limit", "_request_count")

    def __init__(self, limit: int = MAX_REQUESTS) -> None:
        if limit != MAX_REQUESTS:
            raise ValueError("The 2B-1 request budget is fixed at one request.")
        self._limit = limit
        self._request_count = 0

    @property
    def request_count(self) -> int:
        return self._request_count

    def consume_request(self) -> None:
        if self._request_count >= self._limit:
            raise ReconnaissancePolicyError(ReconErrorCode.REQUEST_BUDGET_EXHAUSTED)
        self._request_count += 1


@dataclass(frozen=True, slots=True)
class ReconnaissanceRequest:
    assessment_id: int
    target_id: int
    target: NormalizedTarget = field(repr=False)
    approval_id: str
    stage_name: str = "recon_metadata"
    stage_version: str = "1"
    timeout_seconds: float = 10.0
    limits: RequestLimits = DEFAULT_LIMITS
    correlation_id: str = ""

    def __post_init__(self) -> None:
        if self.assessment_id <= 0 or self.target_id <= 0:
            raise ValueError("Assessment and target IDs must be positive.")
        if not _SAFE_TOKEN.fullmatch(self.stage_name) or not _SAFE_TOKEN.fullmatch(
            self.stage_version
        ):
            raise ValueError("Stage name and version must be safe identifiers.")
        if not _SAFE_TOKEN.fullmatch(self.approval_id):
            raise ValueError("Approval ID must be a safe identifier.")
        if not math.isfinite(self.timeout_seconds) or not 0 < self.timeout_seconds <= MAX_EXECUTION_SECONDS:
            raise ValueError("Execution timeout exceeds the approved runner bound.")
        if self.correlation_id and not _SAFE_TOKEN.fullmatch(self.correlation_id):
            raise ValueError("Correlation ID must be a safe identifier.")
JSONScalar: TypeAlias = None | bool | int | float | str
JSONValue: TypeAlias = JSONScalar | tuple["JSONValue", ...] | Mapping[str, "JSONValue"]


def _freeze_json(value: object) -> JSONValue:
    if value is None or type(value) in (bool, int):
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("Reconnaissance results require finite JSON numbers.")
        return value
    if type(value) is str:
        if not _SAFE_TOKEN.fullmatch(value):
            raise ValueError("Reconnaissance strings must be safe machine-readable tokens.")
        return value
    if type(value) is dict or isinstance(value, MappingProxyType):
        frozen_items: dict[str, JSONValue] = {}
        for key, item in value.items():
            if type(key) is not str or not _SAFE_TOKEN.fullmatch(key):
                raise ValueError("Reconnaissance keys must be safe identifiers.")
            frozen_items[key] = _freeze_json(item)
        return MappingProxyType(frozen_items)
    if type(value) in (tuple, list):
        return tuple(_freeze_json(item) for item in value)
    raise ValueError("Reconnaissance results accept JSON-compatible values only.")


@dataclass(frozen=True, slots=True)
class TransportResponse:
    """Metadata-only response envelope; intentionally has no body field."""

    status_code: int
    content_type: str | None = field(repr=False)
    bytes_received: int
    headers: Mapping[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if not 100 <= self.status_code <= 599 or self.bytes_received < 0:
            raise ValueError("Transport metadata contains an invalid status or byte count.")
        if self.content_type is not None and (
            len(self.content_type) > 256
            or any(ord(char) < 0x20 or ord(char) == 0x7F for char in self.content_type)
        ):
            raise ValueError("Transport content type is malformed.")
        copied: dict[str, str] = {}
        for name, value in self.headers.items():
            if (
                type(name) is not str
                or not _HEADER_NAME.fullmatch(name.lower())
                or type(value) is not str
                or len(value) > 2048
                or any(ord(char) < 0x20 and char != "\t" for char in value)
                or "\x7f" in value
            ):
                raise ValueError("Transport header metadata is malformed.")
            copied[name.lower()] = value.strip()
        object.__setattr__(self, "headers", MappingProxyType(copied))


@dataclass(frozen=True, slots=True)
class ReconnaissanceResult:
    schema_version: str
    target_scheme: str
    target_hostname: str
    target_port: int
    request_count: int
    status_code: int | None
    content_type: str | None
    bytes_received: int
    selected_headers: Mapping[str, str]
    warnings: tuple[ReconnaissanceWarningCode, ...]
    errors: tuple[ReconErrorCode, ...]
    execution_id: UUID
    stage_name: str
    stage_version: str
    execution_status: ExecutionStatus
    started_at: datetime
    finished_at: datetime
    duration_ms: int
    # None means header values were not collected. An empty mapping means they
    # were collected and none of the evaluated headers was present.
    header_evidence: Mapping[str, str] | None = field(
        default=None, repr=False, compare=False
    )
    # Signals from synthetic page text. None means no page text was provided.
    probe_evidence: ProbeEvidence | None = field(
        default=None, repr=False, compare=False
    )
    execution_mode: ExecutionMode = ExecutionMode.SIMULATED
    target_version: str | None = None

    def __post_init__(self) -> None:
        is_lab = ExecutionMode(self.execution_mode) == ExecutionMode.LOCAL_LAB
        max_requests = MAX_LAB_REQUESTS if is_lab else MAX_REQUESTS
        if self.target_version is not None and not (
            is_lab and _SAFE_TOKEN.fullmatch(self.target_version)
        ):
            raise ValueError("Reconnaissance target version is invalid.")
        if is_lab and self.probe_evidence is not None:
            raise ValueError("Synthetic evidence is not allowed in a lab result.")
        if self.header_evidence is not None:
            evidence = dict(self.header_evidence)
            if any(
                name not in EVALUATED_SECURITY_HEADERS
                or type(value) is not str
                or len(value) > 2048
                for name, value in evidence.items()
            ):
                raise ValueError("Reconnaissance header evidence is invalid.")
            object.__setattr__(self, "header_evidence", MappingProxyType(evidence))
        if self.probe_evidence is not None and not isinstance(
            self.probe_evidence, ProbeEvidence
        ):
            raise ValueError("Reconnaissance probe evidence is invalid.")
        if self.schema_version != SCHEMA_VERSION:
            raise ValueError("Unsupported reconnaissance result schema version.")
        if self.target_scheme not in {"http", "https"} or not self.target_hostname:
            raise ValueError("Reconnaissance result target origin is invalid.")
        if not 1 <= self.target_port <= 65535 or not 0 <= self.request_count <= max_requests:
            raise ValueError("Reconnaissance result request metadata is invalid.")
        if self.status_code is not None and not 100 <= self.status_code <= 599:
            raise ValueError("Reconnaissance result status code is invalid.")
        if self.bytes_received < 0 or self.bytes_received > MAX_RESPONSE_BYTES:
            raise ValueError("Reconnaissance result byte count is invalid.")
        if self.content_type is not None and not _SAFE_TOKEN.fullmatch(self.content_type):
            raise ValueError("Reconnaissance result content type must be a safe category.")
        headers: dict[str, str] = {}
        for name, value in self.selected_headers.items():
            if name not in {header.replace("-", "_") for header in ALLOWED_METADATA_HEADERS}:
                raise ValueError("Reconnaissance result contains a disallowed header.")
            if value != "present":
                raise ValueError("Reconnaissance header values must be presence markers.")
            headers[name] = value
        object.__setattr__(self, "selected_headers", MappingProxyType(headers))
        object.__setattr__(self, "warnings", tuple(ReconnaissanceWarningCode(item) for item in self.warnings))
        object.__setattr__(self, "errors", tuple(ReconErrorCode(item) for item in self.errors))
        object.__setattr__(self, "execution_status", ExecutionStatus(self.execution_status))
        if self.execution_status not in {
            ExecutionStatus.COMPLETED,
            ExecutionStatus.FAILED,
            ExecutionStatus.TIMED_OUT,
        }:
            raise ValueError("Reconnaissance results must have a terminal status.")
        for timestamp in (self.started_at, self.finished_at):
            if timestamp.tzinfo is None or timestamp.utcoffset() != timezone.utc.utcoffset(timestamp):
                raise ValueError("Reconnaissance timestamps must be UTC.")
        if self.finished_at < self.started_at or self.duration_ms < 0:
            raise ValueError("Reconnaissance execution timing is invalid.")
