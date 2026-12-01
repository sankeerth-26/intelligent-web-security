"""Stage 7B — Production Hardening & Configuration Tests.

Tests configuration parsing, environment handling, CORS allowlisting,
SQLite constraint validation, health probe contracts, and operational error handling.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import OperationalError, SQLAlchemyError

from app.assessment_runner import AssessmentRunner
from app.config import (
    DEFAULT_CORS_ORIGINS,
    DEFAULT_DATABASE_URL,
    Settings,
    _parse_and_validate_cors_origins,
    _validate_hostname,
    _validate_sqlite_url,
    get_settings,
)
from app.database import BACKEND_DIR, database_is_available, get_db
from app.main import app


# -----------------------------------------------------------------------------
# Configuration & Environment Parsing Tests
# -----------------------------------------------------------------------------


def test_default_settings() -> None:
    """Verify default Settings values when no environment variables are present."""
    settings = Settings.from_env(env={})
    assert settings.database_url == DEFAULT_DATABASE_URL
    assert settings.cors_allowed_origins == DEFAULT_CORS_ORIGINS
    assert settings.environment == "development"


def test_settings_frozen_immutability() -> None:
    """Verify Settings dataclass instances are immutable."""
    settings = Settings.from_env(env={})
    with pytest.raises(FrozenInstanceError):
        settings.environment = "production"  # type: ignore[misc]


def test_settings_from_env_custom_values() -> None:
    """Verify Settings parses valid custom environment variables."""
    custom_env = {
        "DATABASE_URL": "sqlite:///custom_path/custom.db",
        "CORS_ALLOWED_ORIGINS": "https://dashboard.example.local,http://localhost:3000",
        "ENVIRONMENT": "staging",
    }
    settings = Settings.from_env(env=custom_env)
    assert settings.database_url == "sqlite:///custom_path/custom.db"
    assert settings.cors_allowed_origins == (
        "https://dashboard.example.local",
        "http://localhost:3000",
    )
    assert settings.environment == "staging"


def test_get_settings_cached() -> None:
    """Verify get_settings returns a consistent Settings instance."""
    s1 = get_settings()
    s2 = get_settings()
    assert s1 is s2


# -----------------------------------------------------------------------------
# Strict SQLite URL Validation Tests
# -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "valid_url",
    [
        "sqlite:///./data/app.db",
        "sqlite:///data/app.db",
        "sqlite:///app.db",
        "sqlite:////var/data/app.db",
        "sqlite:///C:/Users/test/app.db",
        "sqlite:///:memory:",
        "sqlite://",
    ],
)
def test_validate_sqlite_url_success(valid_url: str) -> None:
    """Verify valid relative, absolute, and in-memory SQLite URLs pass validation."""
    assert _validate_sqlite_url(valid_url) == valid_url
    # Confirm SQLAlchemy make_url parses it without issue
    sa_url = make_url(valid_url)
    assert sa_url.get_backend_name() == "sqlite"


@pytest.mark.parametrize(
    "invalid_url,match_pattern",
    [
        ("postgresql://user:pass@localhost:5432/dbname", "SQLite databases only"),
        ("mysql+pymysql://user:pass@localhost/db", "SQLite databases only"),
        ("https://database.example.com", "SQLite databases only"),
        ("http://localhost/db", "SQLite databases only"),
        ("mongodb://localhost:27017/db", "SQLite databases only"),
        ("sqlite://localhost/data/app.db", "Remote authority/hostname is not supported"),
        ("sqlite://remote-host/data/app.db", "Remote authority/hostname is not supported"),
        ("sqlite:///./data/app.db?mode=ro", "URI query parameters are not supported"),
        ("sqlite:///./data/app.db?cache=shared", "URI query parameters are not supported"),
        ("sqlite:///./data/app.db#fragment", "URL fragments are not supported"),
        ("sqlite:///./data/app.db\x00extra", "Null bytes are not permitted"),
        ("sqlite:///:memory:/extra", "Invalid in-memory SQLite URL format"),
    ],
)
def test_validate_sqlite_url_rejects_invalid(invalid_url: str, match_pattern: str) -> None:
    """Verify strict fail-closed rejection of non-SQLite, remote authority, query, fragment, and null-byte URLs."""
    with pytest.raises(ValueError, match=match_pattern):
        _validate_sqlite_url(invalid_url)


def test_settings_from_env_rejects_non_sqlite_database_url() -> None:
    """Verify Settings.from_env raises ValueError for non-SQLite database URLs."""
    with pytest.raises(ValueError, match="SQLite databases only"):
        Settings.from_env(env={"DATABASE_URL": "postgresql://localhost/db"})


# -----------------------------------------------------------------------------
# Strong CORS Origin Validation Tests
# -----------------------------------------------------------------------------


def test_cors_origins_empty_falls_back_to_defaults() -> None:
    """Verify empty or whitespace-only CORS string falls back to default origins."""
    assert _parse_and_validate_cors_origins(None) == DEFAULT_CORS_ORIGINS
    assert _parse_and_validate_cors_origins("") == DEFAULT_CORS_ORIGINS
    assert _parse_and_validate_cors_origins("   ") == DEFAULT_CORS_ORIGINS


@pytest.mark.parametrize(
    "valid_origin,expected_normalized",
    [
        ("http://localhost:5173", "http://localhost:5173"),
        ("http://localhost:5173/", "http://localhost:5173"),
        ("http://127.0.0.1:5173", "http://127.0.0.1:5173"),
        ("http://192.168.1.100:8000", "http://192.168.1.100:8000"),
        ("http://[::1]:8080", "http://[::1]:8080"),
        ("https://[2001:db8::1]:8443", "https://[2001:db8::1]:8443"),
        ("https://sub.domain-app.example.com", "https://sub.domain-app.example.com"),
        ("http://audit.internal:1", "http://audit.internal:1"),
        ("http://audit.internal:65535", "http://audit.internal:65535"),
        ("https://secure.example.com:443", "https://secure.example.com:443"),
    ],
)
def test_cors_origins_valid_formats(valid_origin: str, expected_normalized: str) -> None:
    """Verify valid HTTP/HTTPS, IPv4, IPv6, port ranges, and domain names are accepted and normalized."""
    assert _parse_and_validate_cors_origins(valid_origin) == (expected_normalized,)


def test_cors_origins_deduplication() -> None:
    """Verify duplicate origins in input are deduplicated while preserving order."""
    raw = "http://localhost:5173, http://localhost:5173/, http://localhost:5173"
    assert _parse_and_validate_cors_origins(raw) == ("http://localhost:5173",)


@pytest.mark.parametrize(
    "invalid_origin,match_pattern",
    [
        # Wildcards
        ("*", "Wildcard origin"),
        ("http://localhost:5173, *", "Wildcard origin"),
        # Trailing slash checks
        ("http://localhost:5173//", "multiple trailing slashes"),
        ("http://localhost:5173///", "multiple trailing slashes"),
        # Ports
        ("http://localhost:0", "out of valid range"),
        ("http://localhost:65536", "out of valid range"),
        ("http://localhost:99999", "out of valid range"),
        ("http://localhost:-1", "malformed or non-numeric port"),
        ("http://localhost:abc", "malformed or non-numeric port"),
        ("http://localhost:", "empty port specification"),
        # Hostname & label syntax (RFC 1123)
        ("http://-badhost.com:8000", "invalid hostname label"),
        ("http://badhost-.com:8000", "invalid hostname label"),
        ("http://bad..host.com:8000", "hostname contains empty label"),
        ("http://.badhost.com:8000", "hostname contains empty label"),
        ("http://badhost.com.:8000", "hostname contains empty label"),
        ("http://", "Must include host"),
        ("http://:8000", "missing hostname"),
        # Malformed IP addresses
        ("http://999.999.999.999:8000", "malformed IPv4 address"),
        ("http://127.0.0.1.1:8000", "malformed IPv4 address"),
        ("http://[:::1]:8000", "malformed IPv6 address"),
        ("http://[xyz]:8000", "malformed IPv6 address"),
        ("http://::1:8000", "IPv6 address must be bracketed"),
        # Path, query, fragment
        ("http://localhost:5173/api", "path component"),
        ("https://app.example.com/subpath/", "path component"),
        ("http://localhost:5173?key=val", "query or fragment"),
        ("http://localhost:5173#section", "query or fragment"),
        # Credentials
        ("http://user:pass@localhost:5173", "Credentials are not permitted"),
        # Schemes
        ("ftp://files.example.com", "Only http and https are permitted"),
        ("ws://socket.example.com", "Only http and https are permitted"),
        ("javascript:void(0)", "Only http and https are permitted"),
        # Whitespace
        ("http:// local host :8000", "contains whitespace"),
        (", , ", "cannot be empty when specified"),
    ],
)
def test_cors_origins_rejects_malformed_inputs(
    invalid_origin: str, match_pattern: str
) -> None:
    """Verify strict fail-closed rejection of ports, hostnames, IPs, paths, and schemes."""
    with pytest.raises(ValueError, match=match_pattern):
        _parse_and_validate_cors_origins(invalid_origin)


# -----------------------------------------------------------------------------
# Read-Only SQLite Metadata Readiness & Path Safety Tests
# -----------------------------------------------------------------------------


def test_liveness_health_endpoint() -> None:
    """Verify GET /api/health returns 200 with status ok independently of database."""
    client = TestClient(app)
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


@pytest.fixture
def isolated_ready_db(tmp_path: Path) -> Iterator[Path]:
    """Provide an isolated temporary SQLite database patched onto app.database.engine."""
    db_file = tmp_path / "readiness_check.db"
    isolated_engine = create_engine(make_url(f"sqlite:///{db_file.as_posix()}"))
    try:
        with isolated_engine.begin() as connection:
            connection.execute(
                text("CREATE TABLE IF NOT EXISTS readiness_probe (id INTEGER PRIMARY KEY)")
            )
        with patch("app.database.engine", isolated_engine):
            yield db_file
    finally:
        isolated_engine.dispose()


def test_readiness_endpoint_available(isolated_ready_db: Path) -> None:
    """Verify GET /api/health/db returns 200 and connected status when database metadata is accessible."""
    assert isolated_ready_db.is_file()
    client = TestClient(app)
    response = client.get("/api/health/db")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "connected"}


def test_readiness_endpoint_unavailable_contract() -> None:
    """Verify GET /api/health/db returns exact 503 response contract when database is down."""
    client = TestClient(app)
    with patch("app.main.database_is_available", return_value=False):
        response = client.get("/api/health/db")
        assert response.status_code == 503
        assert response.json() == {
            "detail": {"status": "error", "database": "unavailable"}
        }


def test_database_is_available_metadata_query_success(isolated_ready_db: Path) -> None:
    """Verify database_is_available executes metadata query against sqlite_master."""
    assert isolated_ready_db.is_file()
    assert database_is_available() is True


def test_database_is_available_returns_false_for_missing_file_without_creating_it(tmp_path: Path) -> None:
    """Verify missing database file safely returns False and prevents SQLite from creating a 0-byte file using an isolated engine."""
    missing_file = tmp_path / "non_existent_target.db"
    assert not missing_file.exists()

    isolated_url = make_url(f"sqlite:///{missing_file.as_posix()}")
    isolated_engine = create_engine(isolated_url)
    try:
        with patch("app.database.engine", isolated_engine):
            available = database_is_available()
            assert available is False
            # Guarantee zero file-creation side-effect
            assert not missing_file.exists()
    finally:
        isolated_engine.dispose()


def test_database_is_available_handles_generic_exception() -> None:
    """Verify database_is_available catches exceptions cleanly and returns False."""
    with patch("app.database.engine.connect") as mock_connect:
        mock_connect.side_effect = OperationalError("SELECT count(*) FROM sqlite_master", {}, Exception("DB locked"))
        assert database_is_available() is False


# -----------------------------------------------------------------------------
# Startup Lifecycle & Assessment Runner Resilience Tests
# -----------------------------------------------------------------------------


def test_startup_lifespan_database_unavailable_resilience(caplog: pytest.LogCaptureFixture) -> None:
    """Verify application startup completes, runner is bound, and health contracts hold when DB is down."""
    original_runner = getattr(app.state, "assessment_runner", None)
    app.state.assessment_runner = None
    try:
        with patch("app.main.database_is_available", return_value=False):
            with caplog.at_level(logging.WARNING):
                with TestClient(app) as client:
                    # 1. Startup warning emitted
                    assert any(
                        "Database connectivity check failed during startup" in r.message
                        for r in caplog.records
                    )
                    # 2. Assessment runner initialized cleanly in app.state
                    assert hasattr(app.state, "assessment_runner")
                    assert app.state.assessment_runner is not None
                    assert isinstance(app.state.assessment_runner, AssessmentRunner)

                    # 3. Liveness probe healthy
                    liveness_resp = client.get("/api/health")
                    assert liveness_resp.status_code == 200
                    assert liveness_resp.json() == {"status": "ok"}

                    # 4. Readiness probe reports exact 503 contract
                    readiness_resp = client.get("/api/health/db")
                    assert readiness_resp.status_code == 503
                    assert readiness_resp.json() == {
                        "detail": {"status": "error", "database": "unavailable"}
                    }
    finally:
        app.state.assessment_runner = original_runner


# -----------------------------------------------------------------------------
# CORS Middleware Enforcement Tests
# -----------------------------------------------------------------------------


def test_cors_middleware_allows_configured_origin() -> None:
    """Verify configured origin receives access-control-allow-origin header without credentials."""
    client = TestClient(app)
    headers = {"Origin": "http://localhost:5173"}
    response = client.get("/api/health", headers=headers)
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"
    assert response.headers.get("access-control-allow-credentials") != "true"


def test_cors_middleware_blocks_unauthorized_origin() -> None:
    """Verify unauthorized origin does not receive access-control-allow-origin header."""
    client = TestClient(app)
    headers = {"Origin": "http://malicious.external.com"}
    response = client.get("/api/health", headers=headers)
    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers


def test_cors_preflight_options_for_allowed_origin() -> None:
    """Verify OPTIONS preflight request for allowed origin succeeds with CORS headers."""
    client = TestClient(app)
    headers = {
        "Origin": "http://localhost:5173",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type",
    }
    response = client.options("/api/targets", headers=headers)
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"
    assert "POST" in response.headers.get("access-control-allow-methods", "")


def test_cors_preflight_options_for_unauthorized_origin() -> None:
    """Verify OPTIONS preflight request for unauthorized origin does not return CORS headers."""
    client = TestClient(app)
    headers = {
        "Origin": "http://unauthorized.domain.org",
        "Access-Control-Request-Method": "POST",
    }
    response = client.options("/api/targets", headers=headers)
    assert "access-control-allow-origin" not in response.headers


# -----------------------------------------------------------------------------
# Error Handling Tests
# -----------------------------------------------------------------------------


def test_database_error_handler_masks_traceback() -> None:
    """Verify global SQLAlchemyError exception handler returns 500 without leaking details."""
    client = TestClient(app)

    def failing_db_override():
        raise OperationalError("SELECT * FROM non_existent", {}, Exception("Database corrupted"))

    app.dependency_overrides[get_db] = failing_db_override
    try:
        response = client.get("/api/targets")
        assert response.status_code == 500
        assert response.json() == {
            "detail": "An unexpected database error occurred"
        }
    finally:
        app.dependency_overrides.pop(get_db, None)
