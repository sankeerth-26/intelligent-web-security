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

from app.execution.contracts import ExecutionStatus
from app.execution.target import NormalizedTarget


SCHEMA_VERSION = "1"
MAX_REQUESTS = 1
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
class TrustedReconnaissanceAuthorization:
    """Internally injected scope metadata, not authentication or proof of consent.

    ``authorization_reference`` and ``provenance`` are audit references from a
    future trusted caller. Their presence does not verify identity or ownership.
    """

    allowed_scheme: str
    canonical_hostname: str
    allowed_ports: frozenset[int]
    allowed_path_prefix: str
    expires_at: datetime
    authorization_reference: str
    provenance: str

    def __post_init__(self) -> None:
        scheme = self.allowed_scheme.lower()
        if scheme not in {"http", "https"}:
            raise ValueError("Authorization scheme must be HTTP or HTTPS.")
        if not self.canonical_hostname or not self.allowed_ports:
            raise ValueError("Authorization must include a hostname and allowed port.")
        if any(not 1 <= port <= 65535 for port in self.allowed_ports):
            raise ValueError("Authorization contains an invalid port.")
        if (
            not self.allowed_path_prefix.startswith("/")
            or "?" in self.allowed_path_prefix
            or "#" in self.allowed_path_prefix
            or "\\" in self.allowed_path_prefix
        ):
            raise ValueError("Authorization path scope must be an absolute path.")
        if self.expires_at.tzinfo is None or self.expires_at.utcoffset() is None:
            raise ValueError("Authorization expiry must be timezone-aware.")
        if not _SAFE_TOKEN.fullmatch(self.authorization_reference) or not _SAFE_TOKEN.fullmatch(
            self.provenance
        ):
            raise ValueError("Authorization audit references must be safe identifiers.")
        object.__setattr__(self, "allowed_scheme", scheme)
        object.__setattr__(self, "allowed_ports", frozenset(self.allowed_ports))


@dataclass(frozen=True, slots=True)
class ReconnaissanceRequest:
    assessment_id: int
    target_id: int
    target: NormalizedTarget = field(repr=False)
    authorization: TrustedReconnaissanceAuthorization | None = field(repr=False)
    stage_name: str = "recon_metadata"
    stage_version: str = "1"
    timeout_seconds: float = 10.0
    limits: RequestLimits = DEFAULT_LIMITS
    resolved_addresses: tuple[str, ...] = ()
    correlation_id: str = ""

    def __post_init__(self) -> None:
        if self.assessment_id <= 0 or self.target_id <= 0:
            raise ValueError("Assessment and target IDs must be positive.")
        if not _SAFE_TOKEN.fullmatch(self.stage_name) or not _SAFE_TOKEN.fullmatch(
            self.stage_version
        ):
            raise ValueError("Stage name and version must be safe identifiers.")
        if not math.isfinite(self.timeout_seconds) or not 0 < self.timeout_seconds <= MAX_EXECUTION_SECONDS:
            raise ValueError("Execution timeout exceeds the approved runner bound.")
        if self.correlation_id and not _SAFE_TOKEN.fullmatch(self.correlation_id):
            raise ValueError("Correlation ID must be a safe identifier.")
        object.__setattr__(self, "resolved_addresses", tuple(self.resolved_addresses))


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

    def __post_init__(self) -> None:
        if self.schema_version != SCHEMA_VERSION:
            raise ValueError("Unsupported reconnaissance result schema version.")
        if self.target_scheme not in {"http", "https"} or not self.target_hostname:
            raise ValueError("Reconnaissance result target origin is invalid.")
        if not 1 <= self.target_port <= 65535 or not 0 <= self.request_count <= MAX_REQUESTS:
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
