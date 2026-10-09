"""Default-deny authorization and pure destination safety policies."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import unquote

from app.authorization.contracts import DerivedAssessmentGrant, QueryPolicy
from app.execution.target import NormalizedTarget

from .contracts import (
    ReconErrorCode,
    ReconnaissancePolicyError,
)


_MALFORMED_PERCENT_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})")
_ENCODED_PATH_SEPARATOR = re.compile(r"%(?:2f|5c)", re.IGNORECASE)
_ENCODED_PATH_CONTROL = re.compile(
    r"%(?:0[0-9a-f]|1[0-9a-f]|7f)", re.IGNORECASE
)
_ENCODED_PERCENT = re.compile(r"%25", re.IGNORECASE)

_METADATA_HOSTS = frozenset(
    {
        "localhost",
        "metadata",
        "metadata.google.internal",
        "metadata.azure.internal",
        "instance-data",
    }
)
_METADATA_ADDRESSES = frozenset(
    {"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254"}
)
_INTERNAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa")


def _strict_unquote(path: str) -> str:
    """Decode percent escapes using strict UTF-8 validation."""
    try:
        return unquote(path, errors="strict")
    except (UnicodeDecodeError, ValueError):
        raise ReconnaissancePolicyError(
            ReconErrorCode.SCOPE_DENIED
        ) from None


def _validate_unambiguous_path(path: str) -> None:
    """Reject ambiguous paths before applying authorization scope checks."""
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "\\" in path
        or "//" in path
        or _MALFORMED_PERCENT_ESCAPE.search(path)
        or _ENCODED_PATH_SEPARATOR.search(path)
        or _ENCODED_PATH_CONTROL.search(path)
        or _ENCODED_PERCENT.search(path)
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in path)
    ):
        raise ReconnaissancePolicyError(ReconErrorCode.SCOPE_DENIED)

    decoded_path = _strict_unquote(path)

    if (
        not decoded_path.startswith("/")
        or "\\" in decoded_path
        or "//" in decoded_path
        or decoded_path.count("/") != path.count("/")
        or any(
            ord(char) < 0x20 or ord(char) == 0x7F
            for char in decoded_path
        )
        or any(
            segment in {".", ".."}
            for segment in decoded_path.split("/")
        )
    ):
        raise ReconnaissancePolicyError(ReconErrorCode.SCOPE_DENIED)

    # A second decoding pass must not change the path.
    # This prevents double-encoded traversal and ambiguous representations.
    if _strict_unquote(decoded_path) != decoded_path:
        raise ReconnaissancePolicyError(ReconErrorCode.SCOPE_DENIED)


class AuthorizationPolicy:
    """Enforce assessment-bound derived grant scope and time validity."""

    def authorize(
        self,
        target: NormalizedTarget,
        grant: DerivedAssessmentGrant | None,
        *,
        target_application_id: int,
        assessment_id: int,
        now: datetime | None = None,
    ) -> None:
        if not isinstance(grant, DerivedAssessmentGrant):
            raise ReconnaissancePolicyError(ReconErrorCode.AUTHORIZATION_DENIED)

        current_time = now or datetime.now(timezone.utc)

        if (
            current_time.tzinfo is None
            or current_time.utcoffset() != timezone.utc.utcoffset(current_time)
            or grant.issued_at.tzinfo is None
            or grant.issued_at.utcoffset() != timezone.utc.utcoffset(grant.issued_at)
            or grant.expires_at.tzinfo is None
            or grant.expires_at.utcoffset() != timezone.utc.utcoffset(grant.expires_at)
            or grant.issued_at >= grant.expires_at
            or grant.issued_at > current_time
            or grant.expires_at <= current_time
            or grant.derived_at.tzinfo is None
            or grant.derived_at.utcoffset() != timezone.utc.utcoffset(grant.derived_at)
            or grant.derived_at < grant.issued_at
            or grant.derived_at >= grant.expires_at
        ):
            raise ReconnaissancePolicyError(ReconErrorCode.AUTHORIZATION_DENIED)

        if (
            type(target_application_id) is not int
            or type(assessment_id) is not int
            or grant.target_application_id != target_application_id
            or grant.assessment_id != assessment_id
        ):
            raise ReconnaissancePolicyError(ReconErrorCode.AUTHORIZATION_DENIED)

        if (
            grant.target.scheme != target.scheme
            or grant.target.hostname != target.hostname
            or grant.target.effective_port != target.effective_port
        ):
            raise ReconnaissancePolicyError(ReconErrorCode.SCOPE_DENIED)

        try:
            query_policy = QueryPolicy(grant.query_policy)
        except (TypeError, ValueError) as exc:
            raise ReconnaissancePolicyError(
                ReconErrorCode.AUTHORIZATION_DENIED
            ) from exc

        _validate_unambiguous_path(grant.allowed_path_prefix)
        _validate_unambiguous_path(target.path)

        prefix = grant.allowed_path_prefix

        if prefix != "/" and target.path != prefix and not (
            target.path.startswith(prefix)
            if prefix.endswith("/")
            else target.path.startswith(prefix + "/")
        ):
            raise ReconnaissancePolicyError(ReconErrorCode.SCOPE_DENIED)

        if query_policy == QueryPolicy.DENY_NON_EMPTY and target.query:
            raise ReconnaissancePolicyError(ReconErrorCode.SCOPE_DENIED)


class DestinationSafetyPolicy:
    """Classify injected addresses only; this policy never resolves or connects.

    A future network transport must apply this check to the actual connected
    address and pin the validated destination at connection time.
    """

    def validate(
        self,
        target: NormalizedTarget,
        resolved_addresses: tuple[str, ...] = (),
    ) -> tuple[str, ...]:
        hostname = target.hostname.lower().rstrip(".")

        if hostname in _METADATA_HOSTS or hostname.endswith(_INTERNAL_SUFFIXES):
            raise ReconnaissancePolicyError(ReconErrorCode.UNSAFE_DESTINATION)

        addresses = list(resolved_addresses)

        try:
            literal = ipaddress.ip_address(target.hostname)
        except ValueError:
            literal = None

        if literal is None and "." not in hostname:
            raise ReconnaissancePolicyError(ReconErrorCode.UNSAFE_DESTINATION)

        if literal is not None:
            if not addresses:
                addresses = [str(literal)]
        elif not addresses:
            # Fail closed: name resolution must be injected by a separately
            # reviewed future transport, never performed by this policy.
            raise ReconnaissancePolicyError(ReconErrorCode.UNSAFE_DESTINATION)

        validated: list[str] = []

        for raw_address in addresses:
            try:
                address = ipaddress.ip_address(raw_address)
            except ValueError as exc:
                raise ReconnaissancePolicyError(
                    ReconErrorCode.UNSAFE_DESTINATION
                ) from exc

            if (
                str(address) in _METADATA_ADDRESSES
                or (
                    isinstance(address, ipaddress.IPv6Address)
                    and address.ipv4_mapped is not None
                )
                or address.is_multicast
                or not address.is_global
            ):
                raise ReconnaissancePolicyError(
                    ReconErrorCode.UNSAFE_DESTINATION
                )

            validated.append(address.compressed.lower())

        if not validated:
            raise ReconnaissancePolicyError(
                ReconErrorCode.UNSAFE_DESTINATION
            )

        return tuple(validated)
