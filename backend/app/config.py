"""Configuration settings for Intelligent Web Security."""

from __future__ import annotations

import ipaddress
import os
import re
import urllib.parse
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Mapping

from sqlalchemy.engine import make_url

from app.lab_profile import DEFAULT_LAB_PROFILE, LAB_PROFILES

BACKEND_DIR = Path(__file__).resolve().parents[1]
DEFAULT_DATABASE_PATH = BACKEND_DIR / "data" / "intelligent_web_security.db"
DEFAULT_DATABASE_URL = f"sqlite:///{DEFAULT_DATABASE_PATH.as_posix()}"
DEFAULT_CORS_ORIGINS = (
    "http://localhost:5173",
    "http://127.0.0.1:5173",
)

_HOSTNAME_LABEL_REGEX = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)


def _validate_sqlite_url(url: str) -> str:
    """Validate that the database URL uses SQLite and has no forbidden components."""
    if "\x00" in url:
        raise ValueError("Null bytes are not permitted in database URL.")

    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "sqlite":
        raise ValueError(
            f"This milestone supports SQLite databases only. Received scheme: {parsed.scheme!r}"
        )

    if parsed.netloc:
        raise ValueError(
            f"Remote authority/hostname is not supported in SQLite database URLs: {parsed.netloc!r}"
        )

    if parsed.query:
        raise ValueError("URI query parameters are not supported in SQLite URLs.")

    if parsed.fragment:
        raise ValueError("URL fragments are not supported in SQLite URLs.")

    # Validate compatibility using SQLAlchemy's make_url parser
    try:
        sa_url = make_url(url)
    except Exception as exc:
        raise ValueError(f"Malformed SQLite database URL: {url!r}") from exc

    if sa_url.get_backend_name() != "sqlite":
        raise ValueError("This milestone supports SQLite databases only.")

    database = sa_url.database
    if database:
        if database.startswith(":memory:") and database != ":memory:":
            raise ValueError(f"Invalid in-memory SQLite URL format: {url!r}")

    return url


def _validate_hostname(hostname: str) -> None:
    """Validate RFC 1123 hostname or valid IPv4/IPv6 address."""
    if not hostname:
        raise ValueError("Invalid CORS origin: host cannot be empty.")

    # IPv6 enclosed in brackets
    if hostname.startswith("[") and hostname.endswith("]"):
        raw_ip = hostname[1:-1]
        try:
            ipaddress.IPv6Address(raw_ip)
            return
        except ValueError:
            raise ValueError(f"Invalid CORS origin: malformed IPv6 address {hostname!r}.")

    # Unbracketed IPv6 is invalid in a URL host
    if ":" in hostname:
        try:
            ipaddress.IPv6Address(hostname)
            raise ValueError(
                f"Invalid CORS origin: IPv6 address must be bracketed in URL: [{hostname}]."
            )
        except ValueError:
            raise ValueError(f"Invalid CORS origin: invalid host with colon: {hostname!r}.")

    # Check for IPv4 address attempt (e.g. all-numeric labels)
    parts = hostname.split(".")
    if all(part.isdigit() for part in parts) and len(parts) > 1:
        try:
            ipaddress.IPv4Address(hostname)
            return
        except ValueError:
            raise ValueError(f"Invalid CORS origin: malformed IPv4 address {hostname!r}.")

    # Try parsing as standard IPv4 address
    try:
        ipaddress.IPv4Address(hostname)
        return
    except ValueError:
        pass

    # RFC 1123 Hostname / Domain validation
    if len(hostname) > 253:
        raise ValueError(f"Invalid CORS origin: hostname exceeds 253 characters: {hostname!r}.")

    for label in parts:
        if not label:
            raise ValueError(f"Invalid CORS origin: hostname contains empty label: {hostname!r}.")
        if len(label) > 63:
            raise ValueError(f"Invalid CORS origin: hostname label exceeds 63 characters: {label!r}.")
        if not _HOSTNAME_LABEL_REGEX.match(label):
            raise ValueError(f"Invalid CORS origin: invalid hostname label {label!r}.")


def _parse_and_validate_cors_origins(raw: str | None) -> tuple[str, ...]:
    """Parse comma-separated CORS allowed origins with fail-closed validation."""
    if raw is None or not raw.strip():
        return DEFAULT_CORS_ORIGINS

    tokens = [tok.strip() for tok in raw.split(",") if tok.strip()]
    if not tokens:
        raise ValueError("CORS_ALLOWED_ORIGINS cannot be empty when specified.")

    validated: list[str] = []
    for origin in tokens:
        if origin == "*":
            raise ValueError(
                "Wildcard origin ('*') is not allowed in CORS_ALLOWED_ORIGINS."
            )

        # Disallow internal whitespace
        if any(c.isspace() for c in origin):
            raise ValueError(f"Invalid CORS origin: contains whitespace in {origin!r}.")

        # Check for credentials in authority
        netloc_raw = origin.split("://", 1)[1] if "://" in origin else origin
        netloc_raw = netloc_raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in netloc_raw:
            raise ValueError(
                f"Invalid CORS origin: Credentials are not permitted in origin: {origin!r}."
            )

        # Check for unbracketed IPv6 address in origin (e.g. http://::1:8000 or http://::1)
        if ":" in netloc_raw and not netloc_raw.startswith("["):
            if netloc_raw.count(":") > 1 or "::" in netloc_raw:
                raise ValueError(
                    f"Invalid CORS origin: IPv6 address must be bracketed in URL: [{netloc_raw}]."
                )

        # Check for multiple trailing slashes after the scheme separator
        scheme_sep = "://"
        if scheme_sep in origin:
            _, authority_and_path = origin.split(scheme_sep, 1)
        else:
            authority_and_path = origin

        if authority_and_path.endswith("//"):
            raise ValueError(
                f"Invalid CORS origin: multiple trailing slashes are not permitted in {origin!r}."
            )
        clean_origin = origin[:-1] if origin.endswith("/") and not origin.endswith("://") else origin

        try:
            parsed = urllib.parse.urlsplit(clean_origin)
        except ValueError as exc:
            err = str(exc).lower()
            if "does not appear to be an ipv4 or ipv6 address" in err or "invalid ipv6" in err:
                raise ValueError(
                    f"Invalid CORS origin: malformed IPv6 address in {origin!r}."
                ) from exc
            raise ValueError(
                f"Invalid CORS origin: malformed URL in {origin!r}: {exc}"
            ) from exc

        if parsed.scheme not in ("http", "https"):
            raise ValueError(
                f"Invalid CORS origin scheme: {parsed.scheme!r}. Only http and https are permitted."
            )

        if not parsed.netloc:
            raise ValueError(f"Invalid CORS origin: {origin!r}. Must include host.")

        if parsed.netloc.endswith(":"):
            raise ValueError(f"Invalid CORS origin: empty port specification in {origin!r}.")

        if parsed.username or parsed.password:
            raise ValueError(
                f"Invalid CORS origin: Credentials are not permitted in origin: {origin!r}."
            )

        if parsed.path and parsed.path != "/":
            raise ValueError(
                f"Invalid CORS origin: {origin!r}. Origin must not contain a path component."
            )

        if parsed.query or parsed.fragment:
            raise ValueError(
                f"Invalid CORS origin: {origin!r}. Origin must not contain query or fragment components."
            )

        # Validate Port
        try:
            port = parsed.port
        except ValueError as exc:
            err = str(exc).lower()
            if "out of range" in err:
                raise ValueError(
                    f"Invalid CORS origin: port out of valid range (1-65535) in {origin!r}."
                ) from exc
            if "does not appear to be an ipv4 or ipv6 address" in err:
                raise ValueError(
                    f"Invalid CORS origin: malformed IPv6 address in {origin!r}."
                ) from exc
            raise ValueError(
                f"Invalid CORS origin: malformed or non-numeric port in {origin!r}."
            ) from exc

        if port is not None and (port < 1 or port > 65535):
            raise ValueError(
                f"Invalid CORS origin: port {port} out of valid range (1-65535)."
            )

        # Validate Hostname
        try:
            hostname = parsed.hostname
        except ValueError as exc:
            err = str(exc).lower()
            if "does not appear to be an ipv4 or ipv6 address" in err:
                raise ValueError(
                    f"Invalid CORS origin: malformed IPv6 address in {origin!r}."
                ) from exc
            raise ValueError(
                f"Invalid CORS origin: malformed host in {origin!r}."
            ) from exc

        if not hostname:
            raise ValueError(f"Invalid CORS origin: missing hostname in {origin!r}.")

        # Re-bracket IPv6 hostname if needed for _validate_hostname
        if parsed.netloc.startswith("["):
            bracketed_host = f"[{hostname}]"
            _validate_hostname(bracketed_host)
        else:
            _validate_hostname(hostname)

        normalized = f"{parsed.scheme}://{parsed.netloc}"
        if normalized not in validated:
            validated.append(normalized)

    return tuple(validated)


def _parse_bool(name: str, raw: str | None) -> bool:
    """Parse an opt-in flag. Unset means off; an unclear value is an error."""
    value = (raw or "").strip().lower()
    if value in ("", "false", "0", "no", "off"):
        return False
    if value in ("true", "1", "yes", "on"):
        return True
    raise ValueError(f"{name} must be 'true' or 'false'.")


_LAB_ORIGIN = re.compile(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})")


def parse_lab_origin(raw: str | None) -> str | None:
    """Return the lab origin, or None if lab mode is off. Anything unclear is an error.

    Only the literal IPv4 loopback address is accepted. A name such as localhost
    would need a lookup, and its result can change.
    """
    value = (raw or "").strip()
    if not value:
        return None
    match = _LAB_ORIGIN.fullmatch(value)
    if match is None or int(match[1]) > 65535:
        raise ValueError(
            "LAB_TARGET_ORIGIN must look like http://127.0.0.1:3000, with the literal "
            "address (not localhost), a port and no path."
        )
    return value


def parse_lab_profile(raw: str | None) -> str:
    """Return the chosen lab profile. Unset means the one without test input."""
    value = (raw or "").strip() or DEFAULT_LAB_PROFILE
    if value not in LAB_PROFILES:
        raise ValueError(f"LAB_PROFILE must be one of: {', '.join(LAB_PROFILES)}.")
    return value


@dataclass(frozen=True)
class Settings:
    """Immutable application settings container."""

    database_url: str = DEFAULT_DATABASE_URL
    cors_allowed_origins: tuple[str, ...] = DEFAULT_CORS_ORIGINS
    environment: str = "development"
    simulation_mode: bool = False
    lab_target_origin: str | None = None
    lab_profile: str = DEFAULT_LAB_PROFILE

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        """Construct Settings from an environment mapping with strict validation."""
        source = os.environ if env is None else env

        raw_db_url = source.get("DATABASE_URL")
        if raw_db_url is not None and raw_db_url.strip():
            db_url = _validate_sqlite_url(raw_db_url.strip())
        else:
            db_url = DEFAULT_DATABASE_URL

        raw_cors = source.get("CORS_ALLOWED_ORIGINS")
        cors_origins = _parse_and_validate_cors_origins(raw_cors)

        raw_env = source.get("ENVIRONMENT", "development").strip()
        environment = raw_env if raw_env else "development"

        return cls(
            database_url=db_url,
            cors_allowed_origins=cors_origins,
            environment=environment,
            simulation_mode=_parse_bool(
                "SIMULATION_MODE", source.get("SIMULATION_MODE")
            ),
            lab_target_origin=parse_lab_origin(source.get("LAB_TARGET_ORIGIN")),
            lab_profile=parse_lab_profile(source.get("LAB_PROFILE")),
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings loaded from the environment."""
    return Settings.from_env()
