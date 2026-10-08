"""Pure parsing and normalization of stored target URLs."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit


class TargetNormalizationError(ValueError):
    """A safe validation error that never includes the input URL."""


@dataclass(frozen=True, slots=True)
class NormalizedTarget:
    scheme: str
    hostname: str
    effective_port: int
    path: str
    query: str = field(repr=False)
    has_query: bool
    fragment: str = field(repr=False)
    has_fragment: bool
    original_url: str = field(repr=False)

    @property
    def request_target(self) -> str:
        """Path and query only; fragments are never sent in an HTTP request."""
        if self.has_query:
            return f"{self.path}?{self.query}"
        return self.path

    def scope_key(self) -> tuple[str, str, int, str, bool, str]:
        """Network-relevant identity, excluding original spelling and fragment."""
        return (
            self.scheme,
            self.hostname,
            self.effective_port,
            self.path,
            self.has_query,
            self.query,
        )


_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)


def _normalize_hostname(hostname: str) -> str:
    if not hostname:
        raise TargetNormalizationError("Target URL must include a hostname.")
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        if ":" in hostname or "%" in hostname:
            raise TargetNormalizationError("Target URL contains an invalid hostname.")
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise TargetNormalizationError(
                "Target URL contains an invalid hostname."
            ) from exc
        labels = (
            ascii_hostname[:-1].split(".")
            if ascii_hostname.endswith(".")
            else ascii_hostname.split(".")
        )
        if (
            len(ascii_hostname) > 254
            or not labels
            or any(not _DNS_LABEL.fullmatch(label) for label in labels)
        ):
            raise TargetNormalizationError("Target URL contains an invalid hostname.")
        return ascii_hostname
    if getattr(address, "scope_id", None) is not None:
        raise TargetNormalizationError("Scoped IP literals are not supported.")
    return address.compressed.lower()


def normalize_target_url(target_url: str) -> NormalizedTarget:
    """Normalize URL authority without resolving or contacting the target.

    Path, query, and fragment text are retained as parsed. Path case and
    trailing-slash distinctions are preserved; percent escapes are not decoded.
    """
    if not isinstance(target_url, str) or not target_url:
        raise TargetNormalizationError("Target URL is required.")
    if any(ord(char) <= 0x20 or ord(char) == 0x7F for char in target_url):
        raise TargetNormalizationError("Target URL contains invalid whitespace.")

    try:
        parsed = urlsplit(target_url)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        explicit_port = parsed.port
    except ValueError as exc:
        raise TargetNormalizationError("Target URL is malformed.") from exc

    if scheme not in {"http", "https"} or not parsed.netloc:
        raise TargetNormalizationError("Target URL must be absolute HTTP or HTTPS.")
    if parsed.username is not None or parsed.password is not None:
        raise TargetNormalizationError("Target URL must not contain user information.")
    if parsed.netloc.endswith(":"):
        raise TargetNormalizationError("Target URL contains an invalid port.")

    normalized_hostname = _normalize_hostname(hostname or "")
    effective_port = (
        explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    )
    if not 1 <= effective_port <= 65535:
        raise TargetNormalizationError("Target URL contains an invalid port.")

    # urlsplit distinguishes an absent delimiter from an explicitly empty value
    # only by examining the original URL. Retain that distinction without
    # decoding or rewriting the value.
    before_fragment = target_url.split("#", 1)[0]
    has_query = "?" in before_fragment
    has_fragment = "#" in target_url

    return NormalizedTarget(
        scheme=scheme,
        hostname=normalized_hostname,
        effective_port=effective_port,
        path=parsed.path or "/",
        query=parsed.query,
        has_query=has_query,
        fragment=parsed.fragment,
        has_fragment=has_fragment,
        original_url=target_url,
    )
