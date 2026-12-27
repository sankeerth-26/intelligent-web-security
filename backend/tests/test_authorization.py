"""Offline tests for manual approvals and assessment-bound grant derivation."""

from __future__ import annotations

import asyncio
import socket
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.authorization.contracts import ManualApprovalRecord, QueryPolicy
from app.authorization.provider import AssessmentGrantProvider
from app.database import Base
from app.execution.target import normalize_target_url
from app.main import app
from app.models import Assessment, TargetApplication
from app.reconnaissance import (
    FakeReconnaissanceTransport,
    ReconErrorCode,
    ReconnaissanceExecutor,
    ReconnaissanceRequest,
    TransportResponse,
)


NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)
TARGET_ID = 4
ASSESSMENT_ID = 12
TARGET_URL = "https://example.test/app"


class MemoryApprovalStore:
    """Test-only in-memory approval lookup; never wired into the application."""

    def __init__(self, record: object | None) -> None:
        self.record = record

    def get(self, approval_id: str):
        if getattr(self.record, "approval_id", None) == approval_id:
            return self.record
        return None


class CountingResolver:
    def __init__(self, addresses: tuple[str, ...] = ("93.184.216.34",)) -> None:
        self.addresses = addresses
        self.calls = 0

    async def resolve(self, _target):
        self.calls += 1
        return self.addresses


def approval_record(**changes) -> ManualApprovalRecord:
    record = ManualApprovalRecord(
        approval_id="approval_123",
        target_application_id=TARGET_ID,
        assessment_id=ASSESSMENT_ID,
        approved_scheme="https",
        approved_hostname="example.test",
        approved_port=443,
        allowed_path_prefix="/app",
        query_policy=QueryPolicy.DENY_NON_EMPTY,
        issued_at=NOW - timedelta(minutes=1),
        expires_at=NOW + timedelta(hours=1),
        approval_statement=(
            "Operator asserts approval for metadata collection under /app."
        ),
        audit_reference="manual_review_1",
    )
    return replace(record, **changes)


def request(
    *,
    url: str = TARGET_URL,
    target_id: int = TARGET_ID,
    assessment_id: int = ASSESSMENT_ID,
    approval_id: str = "approval_123",
) -> ReconnaissanceRequest:
    return ReconnaissanceRequest(
        assessment_id=assessment_id,
        target_id=target_id,
        target=normalize_target_url(url),
        approval_id=approval_id,
    )


@pytest.fixture
def harness():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = Session(engine)
    session.add(
        TargetApplication(id=TARGET_ID, name="offline target", base_url=TARGET_URL)
    )
    session.add(
        Assessment(
            id=ASSESSMENT_ID,
            target_application_id=TARGET_ID,
            status="running",
        )
    )
    session.commit()
    store = MemoryApprovalStore(approval_record())
    resolver = CountingResolver()
    transport = FakeReconnaissanceTransport(
        TransportResponse(200, "text/plain", 0)
    )
    provider = AssessmentGrantProvider(
        session, store, clock=lambda: NOW
    )
    executor = ReconnaissanceExecutor(
        transport,
        grant_provider=provider,
        resolver=resolver,
    )
    try:
        yield session, store, resolver, transport, executor
    finally:
        session.close()
        engine.dispose()


def test_valid_approval_derives_assessment_bound_grant(harness) -> None:
    session, store, _resolver, _transport, _executor = harness
    grant = AssessmentGrantProvider(session, store, clock=lambda: NOW).derive(
        target_application_id=TARGET_ID,
        assessment_id=ASSESSMENT_ID,
        approval_id="approval_123",
    )
    assert grant.target_application_id == TARGET_ID
    assert grant.assessment_id == ASSESSMENT_ID
    assert grant.target.scope_key() == normalize_target_url(TARGET_URL).scope_key()
    assert grant.allowed_path_prefix == "/app"
    assert grant.query_policy == QueryPolicy.DENY_NON_EMPTY


@pytest.mark.parametrize(
    "bad_record",
    [
        None,
        object(),
        approval_record(approval_statement="  "),
        approval_record(approval_statement="x" * 2001),
        approval_record(audit_reference=""),
        approval_record(target_application_id=99),
        approval_record(assessment_id=99),
        approval_record(approved_scheme="http"),
        approval_record(approved_hostname="other.example"),
        approval_record(approved_port=8443),
        approval_record(allowed_path_prefix="/app//"),
        approval_record(query_policy="allow_all"),
        approval_record(expires_at=NOW - timedelta(seconds=1)),
        approval_record(issued_at=NOW + timedelta(seconds=1)),
        approval_record(expires_at=datetime(2030, 2, 1)),
        approval_record(revoked_at=NOW),
    ],
)
def test_invalid_approval_denies_before_resolver_and_transport(harness, bad_record) -> None:
    _session, store, resolver, transport, executor = harness
    store.record = bad_record
    result = asyncio.run(executor.run(request()))
    assert result.execution_status.value == "failed"
    assert result.errors in {
        (ReconErrorCode.AUTHORIZATION_DENIED,),
        (ReconErrorCode.SCOPE_DENIED,),
    }
    assert result.request_count == 0
    assert resolver.calls == 0
    assert transport.calls == 0


@pytest.mark.parametrize("status", ["pending", "completed", "failed"])
def test_assessment_must_be_running_before_resolver_or_transport(harness, status) -> None:
    session, _store, resolver, transport, executor = harness
    session.get(Assessment, ASSESSMENT_ID).status = status
    session.commit()
    result = asyncio.run(executor.run(request()))
    assert result.errors == (ReconErrorCode.AUTHORIZATION_DENIED,)
    assert resolver.calls == 0
    assert transport.calls == 0


@pytest.mark.parametrize(
    ("target_id", "assessment_id"),
    [(99, ASSESSMENT_ID), (TARGET_ID, 99)],
)
def test_missing_target_or_assessment_denies_before_resolver_and_transport(
    harness, target_id, assessment_id
) -> None:
    _session, _store, resolver, transport, executor = harness
    result = asyncio.run(
        executor.run(request(target_id=target_id, assessment_id=assessment_id))
    )
    assert result.errors == (ReconErrorCode.AUTHORIZATION_DENIED,)
    assert resolver.calls == 0
    assert transport.calls == 0


def test_assessment_target_relationship_mismatch_denies_before_side_effects(
    harness,
) -> None:
    session, _store, resolver, transport, executor = harness
    session.add(TargetApplication(id=5, name="other", base_url=TARGET_URL))
    session.commit()
    result = asyncio.run(executor.run(request(target_id=5)))
    assert result.errors == (ReconErrorCode.AUTHORIZATION_DENIED,)
    assert resolver.calls == 0
    assert transport.calls == 0


@pytest.mark.parametrize(
    "unapproved_url",
    [
        "https://other.example/app",
        "https://example.test:8443/app",
        "https://example.test/app2",
        "https://example.test/application",
        "https://example.test/app?secret=value",
    ],
)
def test_request_scope_mismatch_denies_before_resolver_and_transport(
    harness, unapproved_url
) -> None:
    _session, _store, resolver, transport, executor = harness
    result = asyncio.run(executor.run(request(url=unapproved_url)))
    assert result.errors == (ReconErrorCode.SCOPE_DENIED,)
    assert resolver.calls == 0
    assert transport.calls == 0


def test_current_stored_target_scope_change_invalidates_approval(harness) -> None:
    session, _store, resolver, transport, executor = harness
    # The provider session already has this ORM identity cached; a second
    # session changes the stored URL to exercise populate_existing behavior.
    with Session(session.get_bind()) as writer:
        writer.get(TargetApplication, TARGET_ID).base_url = (
            "https://changed.example/app"
        )
        writer.commit()
    result = asyncio.run(executor.run(request()))
    assert result.errors == (ReconErrorCode.AUTHORIZATION_DENIED,)
    assert resolver.calls == 0
    assert transport.calls == 0


def test_empty_query_is_allowed_by_explicit_query_policy(harness) -> None:
    session, _store, resolver, transport, executor = harness
    empty_query_url = "https://example.test/app?"
    session.get(TargetApplication, TARGET_ID).base_url = empty_query_url
    session.commit()
    result = asyncio.run(executor.run(request(url=empty_query_url)))
    assert result.execution_status.value == "completed"
    assert resolver.calls == 1
    assert transport.calls == 1


def test_approval_reference_without_approval_evidence_denies(harness) -> None:
    _session, store, resolver, transport, executor = harness
    # An audit reference remains only a lookup label; blank approval evidence
    # cannot produce a derived grant.
    store.record = approval_record(approval_statement="")
    result = asyncio.run(executor.run(request()))
    assert result.errors == (ReconErrorCode.AUTHORIZATION_DENIED,)
    assert resolver.calls == 0
    assert transport.calls == 0


def test_approval_record_is_immutable_and_statement_is_not_in_grant(harness) -> None:
    session, store, _resolver, _transport, _executor = harness
    grant = AssessmentGrantProvider(session, store, clock=lambda: NOW).derive(
        target_application_id=TARGET_ID,
        assessment_id=ASSESSMENT_ID,
        approval_id="approval_123",
    )
    assert "Operator asserts" not in repr(grant)
    with pytest.raises((AttributeError, TypeError)):
        store.record.expires_at = NOW


def test_valid_grant_calls_only_injected_fakes_and_never_dns_or_sockets(
    harness, monkeypatch
) -> None:
    _session, _store, resolver, transport, executor = harness

    def forbidden(*_args, **_kwargs):
        raise AssertionError("real DNS/socket access is forbidden")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    result = asyncio.run(executor.run(request()))
    assert result.execution_status.value == "completed"
    assert resolver.calls == 1
    assert transport.calls == 1


def test_public_api_has_only_the_local_lab_approval_and_no_grant_schema() -> None:
    paths = app.openapi()["paths"]
    assert [p for p in paths if "approval" in p or "reconnaissance" in p] == [
        "/api/assessments/{assessment_id}/lab-approval"
    ]
    schemas = app.openapi()["components"]["schemas"]
    assert not any("Grant" in name for name in schemas)
    assert {name for name in schemas if "Approval" in name} == {
        "LabApprovalCreate",
        "LabApprovalRead",
    }
    # The caller repeats the configured address and confirms it, and nothing else:
    # no scope, path, lifetime, limit or approval ID can be sent.
    assert set(schemas["LabApprovalCreate"]["properties"]) == {"origin", "confirmation"}
    assert schemas["LabApprovalCreate"]["additionalProperties"] is False
    assert not hasattr(ReconnaissanceRequest, "authorization")


def test_reconnaissance_request_cannot_accept_trusted_authorization() -> None:
    with pytest.raises(TypeError):
        ReconnaissanceRequest(
            assessment_id=ASSESSMENT_ID,
            target_id=TARGET_ID,
            target=normalize_target_url(TARGET_URL),
            approval_id="approval_123",
            authorization=approval_record(),  # type: ignore[call-arg]
        )
