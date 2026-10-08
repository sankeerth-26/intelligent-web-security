"""Default-deny authorization and pure destination safety policies."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import unquote

from app.execution.target import NormalizedTarget, normalize_target_url

from .contracts import (
    ReconErrorCode,
    ReconnaissancePolicyError,
    TrustedReconnaissanceAuthorization,
)


_ENCODED_PATH_SEPARATOR = re.compile(r"%(?:2f|5c)", re.IGNORECASE)
_ENCODED_PATH_CONTROL = re.compile(r"%(?:0[0-9a-f]|1[0-9a-f]|7f)", re.IGNORECASE)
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


def _validate_unambiguous_path(path: str) -> None:
    if (
        not path.startswith("/")
        or "\\" in path
        or "//" in path
        or _ENCODED_PATH_SEPARATOR.search(path)
        or _ENCODED_PATH_CONTROL.search(path)
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in path)
    ):
        raise ReconnaissancePolicyError(ReconErrorCode.SCOPE_DENIED)
    decoded_segments = unquote(path).split("/")
    if any(segment in {".", ".."} for segment in decoded_segments):
        raise ReconnaissancePolicyError(ReconErrorCode.SCOPE_DENIED)


class AuthorizationPolicy:
    """Require explicit, unexpired internally supplied target scope.

    The policy does not authenticate a person, verify ownership, or create an
    authorization grant. A future trusted application component must supply it.
    """

    def authorize(
        self,
        target: NormalizedTarget,
        authorization: TrustedReconnaissanceAuthorization | None,
        *,
        now: datetime | None = None,
    ) -> None:
        if authorization is None:
            raise ReconnaissancePolicyError(ReconErrorCode.AUTHORIZATION_DENIED)
        current_time = now or datetime.now(timezone.utc)
        if current_time.tzinfo is None or current_time.utcoffset() is None:
            raise ValueError("Policy clock must be timezone-aware.")
        if authorization.expires_at <= current_time:
            raise ReconnaissancePolicyError(ReconErrorCode.AUTHORIZATION_DENIED)
        hostname = authorization.canonical_hostname
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"
        try:
            canonical = normalize_target_url(
                f"{authorization.allowed_scheme}://{hostname}"
            )
        except ValueError as exc:
            raise ReconnaissancePolicyError(ReconErrorCode.AUTHORIZATION_DENIED) from exc
        if target.scheme != authorization.allowed_scheme:
            raise ReconnaissancePolicyError(ReconErrorCode.SCOPE_DENIED)
        if target.hostname != canonical.hostname:
            raise ReconnaissancePolicyError(ReconErrorCode.SCOPE_DENIED)
        if target.effective_port not in authorization.allowed_ports:
            raise ReconnaissancePolicyError(ReconErrorCode.SCOPE_DENIED)

        _validate_unambiguous_path(authorization.allowed_path_prefix)
        _validate_unambiguous_path(target.path)
        prefix = authorization.allowed_path_prefix
        if prefix != "/" and target.path != prefix and not (
            target.path.startswith(prefix)
            if prefix.endswith("/")
            else target.path.startswith(prefix + "/")
        ):
            raise ReconnaissancePolicyError(ReconErrorCode.SCOPE_DENIED)
        if target.query:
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
                raise ReconnaissancePolicyError(ReconErrorCode.UNSAFE_DESTINATION) from exc
            if (
                str(address) in _METADATA_ADDRESSES
                or (isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None)
                or address.is_multicast
                or not address.is_global
            ):
                raise ReconnaissancePolicyError(ReconErrorCode.UNSAFE_DESTINATION)
            validated.append(address.compressed.lower())
        if not validated:
            raise ReconnaissancePolicyError(ReconErrorCode.UNSAFE_DESTINATION)
        return tuple(validated)
