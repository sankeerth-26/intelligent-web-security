"""Local-only tests for the Stage 2B-1 reconnaissance foundation."""

from __future__ import annotations

import asyncio

import socket

from dataclasses import replace

from datetime import datetime, timedelta, timezone

import pytest

from sqlalchemy import create_engine

from sqlalchemy.orm import Session

from app.authorization.contracts import (
    DerivedAssessmentGrant,
    ManualApprovalRecord,
    QueryPolicy,
)

from app.authorization.provider import AssessmentGrantProvider

from app.database import Base

from app.execution.contracts import ExecutionStatus

from app.execution.target import normalize_target_url

from app.models import Assessment, TargetApplication

from app.reconnaissance import (
    ALLOWED_METADATA_HEADERS,
    AuthorizationPolicy,
    DestinationSafetyPolicy,
    FakeReconnaissanceTransport,
    ReconErrorCode,
    ReconnaissanceExecutor,
    ReconnaissancePolicyError,
    ReconnaissanceRequest,
    ReconnaissanceTransportError,
    RequestBudget,
    RequestLimits,
    TransportResponse,
)
_DEFAULT_APPROVAL = object()

def target(url: str = "https://example.test/app"):
    return normalize_target_url(url)

def authorization(
    *,
    scheme: str = "https",
    hostname: str = "example.test",
    ports: frozenset[int] = frozenset({443}),
    path: str = "/app",
    expires_at: datetime | None = None,
) -> DerivedAssessmentGrant:
    selected_port = next(iter(ports))
    normalized = normalize_target_url(
        f"{scheme}://{hostname if ':' not in hostname else '[' + hostname + ']'}:{selected_port}/app"
    )
    now = datetime.now(timezone.utc)
    return DerivedAssessmentGrant(
        approval_id="approval_123",
        target_application_id=4,
        assessment_id=12,
        target=normalized,
        allowed_path_prefix=path,
        query_policy=QueryPolicy.DENY_NON_EMPTY,
        derived_at=now,
        issued_at=now - timedelta(minutes=1),
        expires_at=expires_at or now + timedelta(hours=1),
        audit_reference="manual_review_1",
    )

def recon_request(
    url: str = "https://example.test/app",
    *,
    approval_id: str = "approval_123",
    timeout: float = 0.5,
    limits: RequestLimits | None = None,
) -> ReconnaissanceRequest:
    return ReconnaissanceRequest(
        assessment_id=12,
        target_id=4,
        target=target(url),
        approval_id=approval_id,
        timeout_seconds=timeout,
        limits=limits or RequestLimits(),
        correlation_id="recon_test_12",
    )

class _MemoryApprovalStore:
    def __init__(self, record: ManualApprovalRecord | None) -> None:
        self.record = record
    def get(self, approval_id: str) -> ManualApprovalRecord | None:
        return self.record if self.record and self.record.approval_id == approval_id else None

class _FakeAddressResolver:
    def __init__(self, addresses: tuple[str, ...] = ("93.184.216.34",)) -> None:
        self.addresses = addresses
        self.calls = 0
    async def resolve(self, _target):
        self.calls += 1
        return self.addresses

def _approval_for(request: ReconnaissanceRequest, stored_url: str) -> ManualApprovalRecord:
    normalized = normalize_target_url(stored_url)
    now = datetime.now(timezone.utc)
    return ManualApprovalRecord(
        approval_id=request.approval_id,
        target_application_id=request.target_id,
        assessment_id=request.assessment_id,
        approved_scheme=normalized.scheme,
        approved_hostname=normalized.hostname,
        approved_port=normalized.effective_port,
        allowed_path_prefix="/app",
        query_policy=QueryPolicy.DENY_NON_EMPTY,
        issued_at=now - timedelta(minutes=1),
        expires_at=now + timedelta(hours=1),
        approval_statement="Operator asserts approval for metadata collection within /app.",
        audit_reference="manual_review_1",
    )

def run_recon(
    request: ReconnaissanceRequest,
    transport,
    *,
    approval_record: ManualApprovalRecord | None | object = _DEFAULT_APPROVAL,
    addresses: tuple[str, ...] = ("93.184.216.34",),
    stored_url: str | None = None,
    assessment_status: str = "running",
):
    """Exercise the complete path with an ephemeral SQLite DB and fake resolver."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as session:
            target_url = stored_url or request.target.original_url
            stored_target = TargetApplication(
                id=request.target_id, name="offline-test", base_url=target_url
            )
            session.add(stored_target)
            session.add(
                Assessment(
                    id=request.assessment_id,
                    target_application_id=request.target_id,
                    status=assessment_status,
                )
            )
            session.commit()
            record = (
                _approval_for(request, target_url)
                if approval_record is _DEFAULT_APPROVAL
                else approval_record
            )
            resolver = _FakeAddressResolver(addresses)
            provider = AssessmentGrantProvider(
                session, _MemoryApprovalStore(record)  # type: ignore[arg-type]
            )
            result = asyncio.run(
                ReconnaissanceExecutor(
                    transport,
                    grant_provider=provider,
                    resolver=resolver,
                ).run(request)
            )
            return result, resolver
    finally:
        engine.dispose()

def test_authorization_denies_missing_context() -> None:
    with pytest.raises(ReconnaissancePolicyError) as caught:
        AuthorizationPolicy().authorize(
            target(), None, target_application_id=4, assessment_id=12
        )
    assert caught.value.code == ReconErrorCode.AUTHORIZATION_DENIED

def test_authorization_denies_expired_context() -> None:
    expired = authorization(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
    with pytest.raises(ReconnaissancePolicyError) as caught:
        AuthorizationPolicy().authorize(
            target(), expired, target_application_id=4, assessment_id=12
        )
    assert caught.value.code == ReconErrorCode.AUTHORIZATION_DENIED
@pytest.mark.parametrize(
    ("url", "auth"),
    [
        ("http://example.test/app", authorization()),
        ("https://other.test/app", authorization()),
        ("https://example.test:8443/app", authorization()),
        ("https://example.test/application", authorization()),
        ("https://example.test/app/%2e%2e/admin", authorization()),
        ("https://example.test/app%2fadmin", authorization()),
    ],
)

def test_authorization_denies_scope_mismatches(url, auth) -> None:
    with pytest.raises(ReconnaissancePolicyError) as caught:
        AuthorizationPolicy().authorize(
            target(url), auth, target_application_id=4, assessment_id=12
        )
    assert caught.value.code == ReconErrorCode.SCOPE_DENIED

def test_authorization_allows_exact_approved_target() -> None:
    policy = AuthorizationPolicy()
    policy.authorize(
        target(), authorization(), target_application_id=4, assessment_id=12
    )
@pytest.mark.parametrize("path", ["/app//", "//app", "/app/\x00"])

def test_authorization_rejects_noncanonical_path_prefix(path: str) -> None:
    with pytest.raises(ReconnaissancePolicyError) as caught:
        AuthorizationPolicy().authorize(
            target("https://example.test/app/users"),
            authorization(path=path),
            target_application_id=4,
            assessment_id=12,
        )
    assert caught.value.code == ReconErrorCode.SCOPE_DENIED
@pytest.mark.parametrize(
    "path",
    [
        "/app/%2fadmin",
        "/app/%5cadmin",
        "/app/%00admin",
        "/app/%7fadmin",
        "/app/%",
        "/app/%2",
        "/app/%GG",
        "/app/%25",
        "/app/%252e%252e/admin",
        "/app/%FF",
        "/app/%C0%AE",
        "/app/../admin",
        "/app/./admin",
    ],
)

def test_authorization_rejects_ambiguous_encoded_paths(path: str) -> None:
    with pytest.raises(ReconnaissancePolicyError) as caught:
        AuthorizationPolicy().authorize(
            target(f"https://example.test{path}"),
            authorization(),
            target_application_id=4,
            assessment_id=12,
        )
    assert caught.value.code == ReconErrorCode.SCOPE_DENIED
@pytest.mark.parametrize(
    "path",
    [
        "/app/user%20name",
        "/app/item%2Done",
        "/app/item%5Fone",
        "/app/~user",
        "/app/user%40example",
    ],
)

def test_authorization_allows_unambiguous_encoded_paths(path: str) -> None:
    AuthorizationPolicy().authorize(
        target(f"https://example.test{path}"),
        authorization(),
        target_application_id=4,
        assessment_id=12,
    )
@pytest.mark.parametrize(
    "path",
    [
        "/app/%2fadmin",
        "/app/%252e%252e/admin",
        "/app/%FF",
        "/app/%C0%AE",
    ],
)

def test_rejected_paths_never_reach_resolver_or_transport(path: str) -> None:
    transport = FakeReconnaissanceTransport()
    result, resolver = run_recon(
        recon_request(f"https://example.test{path}"),
        transport,
    )
    assert result.errors == (ReconErrorCode.SCOPE_DENIED,)
    assert result.request_count == 0
    assert resolver.calls == 0
    assert transport.calls == 0
@pytest.mark.parametrize("url", [
    "https://example.test/app/",
    "https://example.test/app/users",
    "https://example.test/app/users/profile",
])

def test_canonical_trailing_slash_prefix_allows_its_subtree(url: str) -> None:
    AuthorizationPolicy().authorize(
        target(url),
        authorization(path="/app/"),
        target_application_id=4,
        assessment_id=12,
    )
@pytest.mark.parametrize("url", [
    "https://example.test/app2",
    "https://example.test/application",
])

def test_canonical_trailing_slash_prefix_denies_sibling_paths(url: str) -> None:
    with pytest.raises(ReconnaissancePolicyError) as caught:
        AuthorizationPolicy().authorize(
            target(url),
            authorization(path="/app/"),
            target_application_id=4,
            assessment_id=12,
        )
    assert caught.value.code == ReconErrorCode.SCOPE_DENIED

def test_authorization_allows_empty_query_only() -> None:
    policy = AuthorizationPolicy()
    policy.authorize(
        target("https://example.test/app"),
        authorization(),
        target_application_id=4,
        assessment_id=12,
    )
    policy.authorize(
        target("https://example.test/app?"),
        authorization(),
        target_application_id=4,
        assessment_id=12,
    )
@pytest.mark.parametrize("query", ["q=test", "admin=true"])

def test_authorization_denies_nonempty_query_without_leaking_value(query: str) -> None:
    url = f"https://example.test/app?{query}"
    transport = FakeReconnaissanceTransport()
    result, resolver = run_recon(recon_request(url), transport)
    assert result.errors == (ReconErrorCode.SCOPE_DENIED,)
    assert query not in repr(result)
    assert resolver.calls == 0
    assert transport.calls == 0

def test_authorization_rejects_expiry_without_timezone() -> None:
    malformed = replace(authorization(), expires_at=datetime(2030, 1, 1))
    with pytest.raises(ReconnaissancePolicyError) as caught:
        AuthorizationPolicy().authorize(
            target(), malformed, target_application_id=4, assessment_id=12
        )
    assert caught.value.code == ReconErrorCode.AUTHORIZATION_DENIED
@pytest.mark.parametrize(
    "url",
    [
        "http://localhost/",
        "http://127.0.0.1/",
        "http://[::1]/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://192.168.1.1/",
        "http://169.254.1.1/",
        "http://0.0.0.0/",
        "http://224.0.0.1/",
        "http://[fc00::1]/",
        "http://[fe80::1]/",
        "http://[::]/",
        "http://[ff02::1]/",
        "http://[::ffff:8.8.8.8]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/",
    ],
)

def test_destination_policy_denies_non_public_and_metadata_targets(url) -> None:
    with pytest.raises(ReconnaissancePolicyError) as caught:
        DestinationSafetyPolicy().validate(target(url))
    assert caught.value.code == ReconErrorCode.UNSAFE_DESTINATION

def test_destination_policy_denies_internal_names_and_missing_address_evidence() -> None:
    policy = DestinationSafetyPolicy()
    with pytest.raises(ReconnaissancePolicyError):
        policy.validate(target("https://service.internal/app"), ("93.184.216.34",))
    with pytest.raises(ReconnaissancePolicyError):
        policy.validate(target("https://localhost/app"), ("93.184.216.34",))
    with pytest.raises(ReconnaissancePolicyError):
        policy.validate(target("https://example.test/app"))
@pytest.mark.parametrize("hostname", ["intranet", "database", "printer"])

def test_destination_policy_rejects_single_label_hostnames(hostname: str) -> None:
    policy = DestinationSafetyPolicy()
    with pytest.raises(ReconnaissancePolicyError) as caught:
        policy.validate(target(f"https://{hostname}/app"))
    assert caught.value.code == ReconErrorCode.UNSAFE_DESTINATION

def test_destination_policy_rejects_single_label_hostname_with_global_evidence() -> None:
    with pytest.raises(ReconnaissancePolicyError) as caught:
        DestinationSafetyPolicy().validate(
            target("https://intranet/app"), ("93.184.216.34",)
        )
    assert caught.value.code == ReconErrorCode.UNSAFE_DESTINATION

def test_destination_policy_allows_multilabel_public_hostname_with_global_evidence() -> None:
    assert DestinationSafetyPolicy().validate(
        target("https://www.example.com/app"), ("93.184.216.34",)
    ) == ("93.184.216.34",)

def test_destination_policy_rejects_mixed_public_and_private_addresses() -> None:
    with pytest.raises(ReconnaissancePolicyError):
        DestinationSafetyPolicy().validate(
            target(), ("93.184.216.34", "10.0.0.2")
        )

def test_destination_policy_allows_injected_public_address_without_resolving() -> None:
    assert DestinationSafetyPolicy().validate(target(), ("93.184.216.34",)) == (
        "93.184.216.34",
    )

def test_request_limits_are_fixed_and_response_size_is_bounded() -> None:
    limits = RequestLimits(max_response_bytes=1024)
    assert limits.max_requests == 1
    assert limits.max_redirects == 0
    assert limits.max_discovered_urls == 0
    assert limits.max_crawl_depth == 0
    assert limits.max_concurrent_requests == 1
    assert limits.max_response_bytes == 1024
    with pytest.raises(ValueError):
        RequestLimits(max_requests=2)
    with pytest.raises(ValueError):
        RequestLimits(max_redirects=1)
    with pytest.raises(ValueError):
        RequestLimits(max_response_bytes=300 * 1024)

def test_request_budget_allows_one_and_denies_second_request() -> None:
    budget = RequestBudget()
    budget.consume_request()
    assert budget.request_count == 1
    with pytest.raises(ReconnaissancePolicyError) as caught:
        budget.consume_request()
    assert caught.value.code == ReconErrorCode.REQUEST_BUDGET_EXHAUSTED

def test_fake_transport_returns_deterministic_metadata_and_never_contacts_target() -> None:
    response = TransportResponse(
        status_code=200,
        content_type="text/html; charset=utf-8",
        bytes_received=123,
        headers={
            "content-type": "text/html; charset=utf-8",
            "server": "nginx/1.2",
            "x-frame-options": "DENY",
        },
    )
    transport = FakeReconnaissanceTransport(response)
    result, _resolver = run_recon(recon_request(), transport)
    assert result.execution_status == ExecutionStatus.COMPLETED
    assert result.status_code == 200
    assert result.content_type == "text_html"
    assert result.bytes_received == 123
    assert result.request_count == 1
    assert result.selected_headers == {
        "server": "present",
        "content_type": "present",
        "x_frame_options": "present",
    }
    assert transport.calls == 1
    assert transport.last_max_response_bytes == 256 * 1024

def test_fake_transport_http_error_is_metadata_not_an_exception() -> None:
    transport = FakeReconnaissanceTransport(
        TransportResponse(503, "text/plain", 20, {"server": "private backend value"})
    )
    result, _resolver = run_recon(recon_request(), transport)
    assert result.execution_status == ExecutionStatus.COMPLETED
    assert result.status_code == 503
    assert result.warnings
    assert result.selected_headers == {"server": "present"}
@pytest.mark.parametrize(
    "headers",
    [
        {"authorization": "Bearer secret"},
        {"set-cookie": "session=secret"},
        {"cookie": "session=secret"},
    ],
)

def test_executor_rejects_disallowed_sensitive_headers(headers) -> None:
    transport = FakeReconnaissanceTransport(
        TransportResponse(200, "text/html", 10, headers)
    )
    result, _resolver = run_recon(recon_request(), transport)
    assert result.execution_status == ExecutionStatus.FAILED
    assert result.errors == (ReconErrorCode.INVALID_RESPONSE_METADATA,)
    assert "secret" not in repr(result)

def test_executor_rejects_response_over_size_limit() -> None:
    limits = RequestLimits(max_response_bytes=8)
    response = TransportResponse(200, "text/html", 9)
    result, _resolver = run_recon(
        recon_request(limits=limits), FakeReconnaissanceTransport(response)
    )
    assert result.errors == (ReconErrorCode.RESPONSE_TOO_LARGE,)

def test_transport_metadata_rejects_unbounded_and_malformed_header_values() -> None:
    with pytest.raises(ValueError):
        TransportResponse(200, "text/html", 2, {"server": "x" * 2049})
    with pytest.raises(ValueError):
        TransportResponse(200, "text/html", 2, {"server": "safe\r\nsecret"})

def test_executor_transport_failure_is_safe_and_does_not_leak_exception_text() -> None:
    transport = FakeReconnaissanceTransport(
        error=ReconnaissanceTransportError(ReconErrorCode.TRANSPORT_ERROR)
    )
    result, _resolver = run_recon(recon_request(), transport)
    assert result.execution_status == ExecutionStatus.FAILED
    assert result.errors == (ReconErrorCode.TRANSPORT_ERROR,)
    assert "exception" not in repr(result).lower()

def test_fake_transport_timeout_is_safe_transport_failure() -> None:
    class TimeoutTransport:
        async def get_metadata(self, _target, *, max_response_bytes):
            raise TimeoutError("private transport timeout details")
    result, _resolver = run_recon(recon_request(), TimeoutTransport())
    assert result.execution_status == ExecutionStatus.FAILED
    assert result.errors == (ReconErrorCode.TRANSPORT_ERROR,)
    assert "private transport timeout details" not in repr(result)

def test_executor_timeout_returns_terminal_safe_result() -> None:
    class SlowTransport:
        async def get_metadata(self, _target, *, max_response_bytes):
            await asyncio.sleep(0.1)
            return TransportResponse(200, "text/html", 1)
    result, _resolver = run_recon(
        recon_request(timeout=0.01), SlowTransport()
    )
    assert result.execution_status == ExecutionStatus.TIMED_OUT
    assert result.errors == (ReconErrorCode.TIMED_OUT,)

def test_executor_denies_authorization_before_transport_invocation() -> None:
    transport = FakeReconnaissanceTransport()
    result, resolver = run_recon(
        recon_request(), transport, approval_record=None
    )
    assert result.errors == (ReconErrorCode.AUTHORIZATION_DENIED,)
    assert result.request_count == 0
    assert resolver.calls == 0
    assert transport.calls == 0

def test_executor_denies_unsafe_destination_before_transport_invocation() -> None:
    transport = FakeReconnaissanceTransport()
    result, resolver = run_recon(
        recon_request(), transport, addresses=("127.0.0.1",)
    )
    assert result.errors == (ReconErrorCode.UNSAFE_DESTINATION,)
    assert resolver.calls == 1
    assert transport.calls == 0

def test_executor_invokes_transport_once_and_never_follows_redirects() -> None:
    transport = FakeReconnaissanceTransport(
        TransportResponse(302, "text/html", 0, {"server": "redirector"})
    )
    result, _resolver = run_recon(recon_request(), transport)
    assert transport.calls == 1
    assert result.request_count == 1
    assert result.status_code == 302
    assert result.warnings

def test_result_is_immutable_and_contains_no_body_or_raw_target_query() -> None:
    transport = FakeReconnaissanceTransport(
        TransportResponse(200, "application/json", 5, {"server": "opaque-value"})
    )
    request = recon_request("https://example.test/app?token=private")
    result, _resolver = run_recon(request, transport)
    with pytest.raises(TypeError):
        result.selected_headers["server"] = "changed"
    assert "private" not in repr(result)
    assert "opaque-value" not in repr(result)
    assert not hasattr(result, "body")
    assert not hasattr(result, "response_body")

def test_result_contract_rejects_arbitrary_values_and_header_names() -> None:
    result, _resolver = run_recon(
        recon_request(), FakeReconnaissanceTransport()
    )
    with pytest.raises(ValueError):
        replace(result, selected_headers={"authorization": "present"})
    assert ALLOWED_METADATA_HEADERS

def test_fake_transport_path_performs_no_dns_or_socket_connection(monkeypatch) -> None:
    def forbidden(*_args, **_kwargs):
        raise AssertionError("network access is forbidden")
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    transport = FakeReconnaissanceTransport(TransportResponse(200, "text/plain", 0))
    result, resolver = run_recon(recon_request(), transport)
    assert result.execution_status == ExecutionStatus.COMPLETED
    assert resolver.calls == 1
    assert transport.calls == 1
