"""Header evidence, risk classification, simulation limits and run recovery.

Everything runs in process against temporary SQLite databases and the fake
transport. Any attempt to resolve or open a network connection fails the test.
"""

from __future__ import annotations

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import socket
import urllib.request

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

import app.database as database
import app.main as main_module
from app.assessment_runner import (
    INTERRUPTED_ERROR_CODE,
    InMemoryApprovalStore,
    create_default_assessment_runner,
    recover_interrupted_assessments,
)
from app.authorization.contracts import ManualApprovalRecord
from app.config import Settings
from app.database import Base, get_db
from app.execution.target import normalize_target_url
from app.main import app, get_assessment_runner
from app.models import Assessment, TargetApplication, utc_now
from app.reconnaissance.contracts import TransportResponse
from app.reconnaissance.transport import FakeReconnaissanceTransport
from app.reporting import classify_finding_status
from app.simulation import (
    APPROVAL_LIFETIME,
    DEMO_SCENARIOS,
    SIMULATED_DEMO_HOSTS,
    SYNTHETIC_SCENARIOS,
    SimulationApprovalIssuer,
    is_simulation_host,
)
from app.vulnerability_detection import (
    FindingStatus,
    VulnerabilityDetector,
    VulnerabilityEvidence,
)

COMPLIANT = {
    "x-content-type-options": "nosniff",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "strict-transport-security": "max-age=31536000",
    "x-frame-options": "DENY",
}


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def blocked(*_args, **_kwargs):
        raise AssertionError("Network access attempted")

    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(urllib.request, "urlopen", blocked)


@pytest.fixture
def transport_hosts(monkeypatch):
    """Record every hostname that reaches the fake transport."""
    hosts: list[str] = []
    original = FakeReconnaissanceTransport.get_metadata

    async def recording(self, target, *, max_response_bytes):
        hosts.append(target.hostname)
        return await original(self, target, max_response_bytes=max_response_bytes)

    monkeypatch.setattr(FakeReconnaissanceTransport, "get_metadata", recording)
    return hosts


@pytest.fixture
def sessions(tmp_path):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'reliability.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine, autoflush=False, autocommit=False)
    engine.dispose()


class Api:
    """Drives the real API with a runner chosen by each test."""

    def __init__(self, client: TestClient, sessions) -> None:
        self.client = client
        self.sessions = sessions
        self.use_runner()

    def use_runner(self, **kwargs):
        self.runner = create_default_assessment_runner(self.sessions, **kwargs)
        app.dependency_overrides[get_assessment_runner] = lambda: self.runner

    def create(self, url: str, name: str = "Synthetic") -> tuple[int, int]:
        target = self.client.post("/api/targets", json={"name": name, "base_url": url})
        assert target.status_code == 201
        target_id = target.json()["id"]
        created = self.client.post(f"/api/targets/{target_id}/assessments").json()
        return target_id, created["id"]

    def approve(self, target_id: int, assessment_id: int, url: str) -> None:
        target = normalize_target_url(url)
        now = utc_now()
        self.runner.approval_store.set(
            ManualApprovalRecord(
                approval_id=f"approval_{target_id}_{assessment_id}",
                target_application_id=target_id,
                assessment_id=assessment_id,
                approved_scheme=target.scheme,
                approved_hostname=target.hostname,
                approved_port=target.effective_port,
                allowed_path_prefix="/",
                query_policy="deny_non_empty",
                issued_at=now - timedelta(minutes=1),
                expires_at=now + timedelta(minutes=5),
                approval_statement="Synthetic test approval",
                audit_reference="TEST",
            )
        )

    def start(self, assessment_id: int) -> dict:
        response = self.client.post(f"/api/assessments/{assessment_id}/start")
        assert response.status_code == 200
        return self.client.get(f"/api/assessments/{assessment_id}").json()

    def report(self, assessment_id: int) -> dict:
        response = self.client.get(f"/api/assessments/{assessment_id}/report")
        assert response.status_code == 200
        return response.json()

    def run_approved(self, url: str, response: TransportResponse) -> dict:
        self.use_runner(transport_response=response)
        target_id, assessment_id = self.create(url)
        self.approve(target_id, assessment_id, url)
        assert self.start(assessment_id)["status"] == "completed"
        return self.report(assessment_id)

    def run_simulated_demo(self, url: str) -> dict:
        """Register, start and report one simulated assessment (runner already chosen)."""
        _, assessment_id = self.create(url)
        assert self.start(assessment_id)["status"] == "completed"
        return self.report(assessment_id)


@pytest.fixture
def api(sessions) -> Iterator[Api]:
    def override() -> Iterator[Session]:
        with sessions() as session:
            yield session

    app.dependency_overrides[get_db] = override
    with TestClient(app) as client:
        yield Api(client, sessions)
    app.dependency_overrides.clear()


def response(headers: dict[str, str], status_code: int = 200) -> TransportResponse:
    return TransportResponse(
        status_code=status_code,
        content_type="text/html",
        bytes_received=10,
        headers=headers,
    )


# --- header evidence and risk ------------------------------------------------


def test_compliant_headers_produce_no_findings_and_risk_none(api):
    report = api.run_approved("https://site.test/", response(COMPLIANT))
    assert report["outcome"] == "analysis_complete"
    assert report["findings"] == []
    assert report["summary"]["overall_risk"] == "none"


def test_missing_headers_are_confirmed_findings(api):
    report = api.run_approved("https://site.test/", response({}))
    assert {f["rule_id"] for f in report["findings"]} == {
        "WEB-HEADER-001",
        "WEB-HEADER-002",
        "WEB-HEADER-003",
        "WEB-HEADER-004",
    }
    assert {f["classification"] for f in report["findings"]} == {"confirmed"}
    assert report["summary"]["confirmed_findings"] == 4
    assert report["summary"]["overall_risk"] == "high"


def test_only_the_noncompliant_header_is_reported(api):
    headers = {**COMPLIANT, "x-content-type-options": "sniff"}
    report = api.run_approved("https://site.test/", response(headers))
    assert [f["rule_id"] for f in report["findings"]] == ["WEB-HEADER-001"]
    assert report["summary"]["overall_risk"] == "low"


def test_inconclusive_check_alone_gives_unknown_risk(api):
    headers = {**COMPLIANT, "strict-transport-security": "max-age=1, max-age=2"}
    report = api.run_approved("https://site.test/", response(headers))
    summary = report["summary"]
    assert (summary["confirmed_findings"], summary["inconclusive_findings"]) == (0, 1)
    assert summary["overall_risk"] == "unknown"
    assert sum(summary["severity_counts"].values()) == 0
    assert report["recommendations"] == []


def test_confirmed_finding_sets_risk_even_with_inconclusive_checks(api):
    headers = {
        **COMPLIANT,
        "x-content-type-options": "sniff",
        "strict-transport-security": "max-age=1, max-age=2",
    }
    summary = api.run_approved("https://site.test/", response(headers))["summary"]
    assert (summary["confirmed_findings"], summary["inconclusive_findings"]) == (1, 1)
    # The inconclusive HSTS rule is rated medium and must not raise the risk.
    assert summary["overall_risk"] == "low"


@pytest.mark.parametrize("status_code", [302, 404, 500])
def test_non_success_responses_only_yield_potential_header_findings(api, status_code):
    report = api.run_approved("https://site.test/", response({}, status_code))
    assert {f["classification"] for f in report["findings"]} == {"potential"}
    assert report["summary"]["potential_findings"] == 4
    assert report["summary"]["overall_risk"] == "unknown"


@pytest.mark.parametrize(
    ("status_code", "classification"),
    [(200, "confirmed"), (301, "potential"), (404, "confirmed")],
)
def test_cleartext_http_is_only_potential_when_redirected(
    api, status_code, classification
):
    report = api.run_approved("http://site.test/", response(COMPLIANT, status_code))
    transport = [f for f in report["findings"] if f["rule_id"] == "WEB-TRANSPORT-001"]
    assert [f["classification"] for f in transport] == [classification]


def test_uncollected_headers_stay_inconclusive():
    findings = VulnerabilityDetector().detect(
        VulnerabilityEvidence(target_hostname="site.test", status_code=200, headers=None)
    )
    assert {f.status for f in findings} == {FindingStatus.INSUFFICIENT_EVIDENCE}


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"x-content-type-options": "nosniff, nosniff"}, []),
        ({"content-security-policy": "default-src 'self'", "x-frame-options": "DENY, DENY"}, []),
        (
            {"content-security-policy": "default-src 'self'", "x-frame-options": "DENY, SAMEORIGIN"},
            ["WEB-HEADER-004"],
        ),
        (
            {"content-security-policy": "frame-ancestors *", "x-frame-options": "x"},
            ["WEB-HEADER-004"],
        ),
    ],
)
def test_repeated_and_wildcard_header_values(changes, expected):
    findings = VulnerabilityDetector().detect(
        VulnerabilityEvidence(
            target_hostname="site.test", status_code=200, headers={**COMPLIANT, **changes}
        )
    )
    assert [f.rule_id for f in findings] == expected


def test_unrecognized_finding_status_is_never_confirmed():
    assert classify_finding_status("something_new") == "inconclusive"


def test_header_values_are_not_persisted_or_returned(api):
    secret = "default-src 'self' https://internal-only.test"
    report = api.run_approved(
        "https://site.test/",
        response({"content-security-policy": secret, "x-content-type-options": "marker-value"}),
    )
    stored = api.client.get(f"/api/assessments/{report['assessment_id']}/findings").text
    for text in (str(report), stored):
        assert "internal-only" not in text
        assert "marker-value" not in text


# --- association, path and time ------------------------------------------------


def test_findings_keep_real_path_time_target_and_assessment(api):
    before = datetime.now(timezone.utc)
    api.use_runner(simulation_mode=True)
    first_target, first = api.create("https://alpha.test/shop/cart", "Alpha")
    second_target, second = api.create("http://beta.test:8080/", "Beta")
    api.start(first)
    api.start(second)

    rows = api.client.get("/api/findings").json()
    owners = {(r["assessment_id"], r["target_id"], r["target_name"]) for r in rows}
    assert owners == {(first, first_target, "Alpha"), (second, second_target, "Beta")}
    for row in rows:
        alpha = row["assessment_id"] == first
        assert row["target_path"] == ("/shop/cart" if alpha else "/")
        assert row["affected_component"] == (
            "https://alpha.test/shop/cart" if alpha else "http://beta.test:8080/"
        )
        created = datetime.fromisoformat(row["created_at"])
        assert before <= created <= datetime.now(timezone.utc)
    for assessment_id in (first, second):
        ids = {f["id"] for f in api.report(assessment_id)["findings"]}
        assert ids == {r["id"] for r in rows if r["assessment_id"] == assessment_id}


def test_all_assessments_endpoint_lists_every_target_newest_first(api):
    _, first = api.create("https://alpha.test/")
    _, second = api.create("https://beta.test/")
    rows = api.client.get("/api/assessments").json()
    assert [r["id"] for r in rows] == [second, first]
    assert {r["execution_mode"] for r in rows} == {"simulated"}


# --- simulation boundary ----------------------------------------------------------


def test_simulation_mode_is_off_by_default():
    assert Settings.from_env({}).simulation_mode is False
    assert create_default_assessment_runner(lambda: None).simulation_mode is False


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("true", True), ("ON", True), ("1", True), ("false", False), ("", False), ("0", False)],
)
def test_simulation_flag_parsing(raw, expected):
    assert Settings.from_env({"SIMULATION_MODE": raw}).simulation_mode is expected


def test_unclear_simulation_flag_is_rejected():
    with pytest.raises(ValueError, match="SIMULATION_MODE"):
        Settings.from_env({"SIMULATION_MODE": "maybe"})


def test_test_hosts_are_denied_when_simulation_is_off(api, transport_hosts):
    _, assessment_id = api.create("https://missing-headers.test/")
    result = api.start(assessment_id)
    assert (result["status"], result["error_code"]) == ("failed", "authorization_denied")
    assert transport_hosts == []
    assert api.client.get("/api/system").json()["simulation_mode"] is False


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/",
        "https://site.test.example.com/",
        "https://sitetest/",
        "https://site.test./",
        "https://site.testing/",
        "https://example.com/site.test",
        "http://localhost:3000/",
        "http://127.0.0.1/",
        "http://169.254.169.254/",
        "http://test/",
    ],
)
def test_simulation_never_approves_other_hosts(api, transport_hosts, url):
    api.use_runner(simulation_mode=True)
    _, assessment_id = api.create(url)
    result = api.start(assessment_id)
    assert (result["status"], result["error_code"]) == ("failed", "authorization_denied")
    assert transport_hosts == []
    assert api.runner.approval_store._records == {}


def test_simulation_still_applies_scope_policy(api, transport_hosts):
    api.use_runner(simulation_mode=True)
    _, assessment_id = api.create("https://site.test/?page=1")
    result = api.start(assessment_id)
    assert (result["status"], result["error_code"]) == ("failed", "scope_denied")
    assert transport_hosts == []


def test_simulation_approval_is_short_lived_and_revoked_after_the_run(api):
    api.use_runner(simulation_mode=True)
    target_id, assessment_id = api.create("https://site.test/")
    assert api.start(assessment_id)["status"] == "completed"
    record = api.runner.approval_store.get(f"approval_{target_id}_{assessment_id}")
    assert record.expires_at - record.issued_at == APPROVAL_LIFETIME
    assert APPROVAL_LIFETIME <= timedelta(minutes=1)
    assert record.revoked_at is not None


def test_simulation_does_not_replace_a_revoked_approval(api, transport_hosts):
    api.use_runner(simulation_mode=True)
    url = "https://site.test/"
    target_id, assessment_id = api.create(url)
    api.approve(target_id, assessment_id, url)
    api.runner.approval_store.revoke(f"approval_{target_id}_{assessment_id}")
    assert api.start(assessment_id)["error_code"] == "authorization_denied"
    assert transport_hosts == []


def test_issuer_and_host_check_are_strict():
    assert is_simulation_host("a.b.test")
    assert not is_simulation_host(".test")
    store = InMemoryApprovalStore()
    issued = SimulationApprovalIssuer(store).issue(
        normalize_target_url("https://example.com/"),
        target_id=1,
        assessment_id=1,
        approval_id="approval_1_1",
    )
    assert issued is False
    assert store.get("approval_1_1") is None


@pytest.mark.parametrize(
    ("hostname", "status", "risk", "counts"),
    [
        ("compliant.test", "completed", "none", (0, 0, 0)),
        ("missing-headers.test", "completed", "high", (4, 0, 0)),
        ("weak-policy.test", "completed", "high", (4, 0, 0)),
        ("redirect.test", "completed", "unknown", (0, 4, 0)),
        ("ambiguous.test", "completed", "unknown", (0, 0, 1)),
        ("unavailable.test", "failed", "unknown", (0, 0, 0)),
        ("sqli-confirmed.test", "completed", "critical", (1, 0, 0)),
        ("sqli-potential.test", "completed", "unknown", (0, 1, 0)),
        ("sqli-safe.test", "completed", "none", (0, 0, 0)),
        ("sqli-inconclusive.test", "completed", "unknown", (0, 0, 1)),
        ("xss-confirmed.test", "completed", "high", (1, 0, 0)),
        ("xss-potential.test", "completed", "unknown", (0, 1, 0)),
        ("xss-safe.test", "completed", "none", (0, 0, 0)),
        ("xss-inconclusive.test", "completed", "unknown", (0, 0, 1)),
    ],
)
def test_published_scenarios_match_their_descriptions(
    api, transport_hosts, hostname, status, risk, counts
):
    api.use_runner(simulation_mode=True)
    scenario = next(s for s in SYNTHETIC_SCENARIOS if s.hostname == hostname)
    _, assessment_id = api.create(scenario.url)
    assert api.start(assessment_id)["status"] == status
    summary = api.report(assessment_id)["summary"]
    assert summary["overall_risk"] == risk
    assert (
        summary["confirmed_findings"],
        summary["potential_findings"],
        summary["inconclusive_findings"],
    ) == counts
    assert transport_hosts == [hostname]


def test_reports_and_exports_are_labelled_simulated(api):
    api.use_runner(simulation_mode=True)
    _, assessment_id = api.create("https://ambiguous.test/")
    api.start(assessment_id)
    report = api.report(assessment_id)
    assert report["execution_mode"] == "simulated"
    assert "never contacted" in report["mode_notice"]
    base = f"/api/assessments/{assessment_id}/report/export?format="
    assert api.client.get(base + "json").json()["execution_mode"] == "simulated"
    markdown = api.client.get(base + "markdown").text
    assert "SIMULATED ASSESSMENT" in markdown
    assert "not rated, because the check was inconclusive" in markdown


def test_system_info_reports_real_capabilities(api):
    api.use_runner(simulation_mode=True)
    info = api.client.get("/api/system").json()
    assert info["simulation_mode"] is True
    assert info["live_scanning_available"] is False
    assert info["transport"] == "FakeReconnaissanceTransport"
    assert len(info["rules"]) == 7
    assert all(is_simulation_host(normalize_target_url(t["url"]).hostname) for t in info["simulation_targets"])


# --- interrupted runs -----------------------------------------------------------------


def _seed(sessions) -> dict[str, int]:
    with sessions() as session:
        target = TargetApplication(name="T", base_url="https://site.test/")
        session.add(target)
        session.flush()
        rows = {
            status: Assessment(target_application_id=target.id, status=status)
            for status in ("pending", "running", "completed", "failed")
        }
        session.add_all(rows.values())
        session.commit()
        return {status: row.id for status, row in rows.items()}


def test_recovery_only_changes_running_assessments(sessions):
    ids = _seed(sessions)
    assert recover_interrupted_assessments(sessions) == 1
    assert recover_interrupted_assessments(sessions) == 0
    with sessions() as session:
        recovered = session.get(Assessment, ids["running"])
        assert recovered.status == "failed"
        assert recovered.error_code == INTERRUPTED_ERROR_CODE
        assert recovered.completed_at is not None
        for status in ("pending", "completed", "failed"):
            row = session.get(Assessment, ids[status])
            assert (row.status, row.error_code) == (status, None)


def test_startup_recovers_interrupted_runs(sessions, monkeypatch):
    ids = _seed(sessions)
    monkeypatch.setattr(main_module, "SessionLocal", sessions)
    monkeypatch.setattr(main_module, "database_is_available", lambda: True)
    monkeypatch.setattr(app.state, "assessment_runner", None, raising=False)
    with TestClient(app):
        assert app.state.assessment_runner.simulation_mode is False
    with sessions() as session:
        assert session.get(Assessment, ids["running"]).error_code == "interrupted"


def test_startup_survives_a_database_without_tables(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{(tmp_path / 'empty.db').as_posix()}")
    monkeypatch.setattr(main_module, "SessionLocal", sessionmaker(bind=engine))
    monkeypatch.setattr(main_module, "database_is_available", lambda: True)
    monkeypatch.setattr(app.state, "assessment_runner", None, raising=False)
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
    engine.dispose()


# --- review corrections ----------------------------------------------------------


@pytest.mark.parametrize(
    ("outcome", "cause"),
    [
        (None, "marked as completed by hand"),
        ("insufficient_evidence", "did not collect enough evidence"),
    ],
)
def test_completion_without_checks_is_not_a_clean_assessment(
    api, sessions, outcome, cause
):
    target_id, assessment_id = api.create("https://site.test/")
    with sessions() as session:
        row = session.get(Assessment, assessment_id)
        row.status, row.outcome = "running", outcome
        session.commit()
    completed = api.client.post(f"/api/assessments/{assessment_id}/complete")
    assert completed.json()["status"] == "completed"

    summary = api.report(assessment_id)["summary"]
    assert summary["overall_risk"] == "unknown"
    assert "No security checks were evaluated" in summary["risk_description"]

    base = f"/api/assessments/{assessment_id}/report/export?format="
    markdown = api.client.get(base + "markdown").text
    assert "## No Security Checks Evaluated" in markdown
    assert cause in markdown and cause in summary["risk_description"]
    assert "No vulnerability findings were detected" not in markdown
    exported = api.client.get(base + "json").json()
    assert exported["summary"]["overall_risk"] == "unknown"
    assert "not a clean result" in exported["summary"]["risk_description"]


@pytest.mark.parametrize(
    ("error_code", "label"),
    [
        (None, "Marked as Failed"),
        ("authorization_denied", "Authorization Denied"),
        ("scope_denied", "Outside Approved Scope"),
        ("interrupted", "Assessment Interrupted"),
        ("transport_error", "Assessment Failed"),
    ],
)
def test_exports_name_the_kind_of_failure(api, sessions, error_code, label):
    _, assessment_id = api.create("https://site.test/")
    with sessions() as session:
        row = session.get(Assessment, assessment_id)
        row.status, row.error_code = "failed", error_code
        session.commit()
    markdown = api.client.get(
        f"/api/assessments/{assessment_id}/report/export?format=markdown"
    ).text
    assert f"> **{label}**: " in markdown
    assert "No vulnerability findings were detected" not in markdown
    assert api.report(assessment_id)["error_code"] == error_code


def test_unfinished_assessments_have_no_report(api, sessions):
    for assessment_id in list(_seed(sessions).values())[:2]:
        base = f"/api/assessments/{assessment_id}/report"
        assert api.client.get(base).status_code == 409
        assert api.client.get(base + "/export?format=json").status_code == 409


def test_evaluated_clean_assessment_keeps_its_wording(api):
    report = api.run_approved("https://site.test/", response(COMPLIANT))
    markdown = api.client.get(
        f"/api/assessments/{report['assessment_id']}/report/export?format=markdown"
    ).text
    assert "No vulnerability findings were detected for evaluated rules" in markdown
    assert "No Security Checks Evaluated" not in markdown


@pytest.mark.asyncio
@pytest.mark.parametrize("manual_status", ["failed", "completed"])
async def test_manual_transition_during_the_final_write_is_kept(sessions, manual_status):
    ids = _seed(sessions)
    opened = 0

    def racing_sessions():
        """Commit a manual transition right after the runner's last state check."""
        nonlocal opened
        opened += 1
        session = sessions()
        if opened == 2:
            original = session.get

            def get(*args, **kwargs):
                row = original(*args, **kwargs)
                session.get = original
                with sessions() as other:
                    other.get(Assessment, ids["running"]).status = manual_status
                    other.commit()
                return row

            session.get = get
        return session

    runner = create_default_assessment_runner(racing_sessions, simulation_mode=True)
    result = await runner.run_assessment(ids["running"])
    assert (result.status, result.outcome) == (manual_status, "invalid_state")
    with sessions() as session:
        row = session.get(Assessment, ids["running"])
        assert (row.status, row.outcome, row.findings) == (manual_status, None, [])


@pytest.mark.asyncio
async def test_failure_to_issue_an_approval_ends_the_run(sessions, monkeypatch):
    ids = _seed(sessions)

    def broken(*_args, **_kwargs):
        raise RuntimeError("store unavailable")

    monkeypatch.setattr(SimulationApprovalIssuer, "issue", broken)
    runner = create_default_assessment_runner(sessions, simulation_mode=True)
    result = await runner.run_assessment(ids["running"])
    assert (result.status, result.error_code) == ("failed", "internal_error")


def test_many_simultaneous_starts_do_not_exhaust_connections(monkeypatch):
    """Uses the application's own engine, which conftest points at a temp file."""
    assert "sentinel-tests-" in str(database.engine.url.database)
    Base.metadata.create_all(database.engine)
    monkeypatch.setattr(
        app.state,
        "assessment_runner",
        create_default_assessment_runner(simulation_mode=True),
        raising=False,
    )
    try:
        with TestClient(app) as client:
            target_id = client.post(
                "/api/targets", json={"name": "T", "base_url": "https://site.test/"}
            ).json()["id"]
            ids = [
                client.post(f"/api/targets/{target_id}/assessments").json()["id"]
                for _ in range(24)
            ]
            with ThreadPoolExecutor(24) as pool:
                started = [
                    pool.submit(client.post, f"/api/assessments/{i}/start") for i in ids
                ]
                assert {f.result(timeout=20).status_code for f in started} == {200}
            rows = client.get("/api/assessments").json()
        assert {r["status"] for r in rows} == {"completed"}
    finally:
        Base.metadata.drop_all(database.engine)


def test_reports_redact_secrets_in_stored_urls(api, sessions):
    with sessions() as session:
        target = TargetApplication(
            name="Old", base_url="https://alice:hunter2@site.test/a?token=s3cret#frag"
        )
        session.add(target)
        session.flush()
        row = Assessment(target_application_id=target.id, status="failed")
        session.add(row)
        session.commit()
        assessment_id = row.id
    report = api.report(assessment_id)
    assert report["target_base_url"] == "https://site.test/a?token=[redacted]"
    base = f"/api/assessments/{assessment_id}/report/export?format="
    for text in (api.client.get(base + f).text for f in ("json", "markdown")):
        assert "hunter2" not in text
        assert "s3cret" not in text


@pytest.mark.parametrize(
    ("csp", "expected"),
    [
        ("frame-ancestors *, default-src 'self'", ["WEB-HEADER-004"]),
        ("frame-ancestors *, frame-ancestors 'none'", []),
        ("default-src 'self', frame-ancestors 'self'", []),
    ],
)
def test_framing_check_reads_each_enforced_policy(csp, expected):
    headers = {
        "x-content-type-options": "nosniff",
        "strict-transport-security": "max-age=1",
        "content-security-policy": csp,
    }
    findings = VulnerabilityDetector().detect(
        VulnerabilityEvidence(target_hostname="site.test", status_code=200, headers=headers)
    )
    assert [f.rule_id for f in findings] == expected


# --- repeatable simulated demonstration sites -----------------------------------------


def _finding_signature(report: dict) -> list[tuple]:
    """A deterministic fingerprint of a report's security content (no IDs/timestamps)."""
    rows = []
    for f in report["findings"]:
        cvss = f.get("cvss") or {}
        rows.append(
            (
                f["rule_id"],
                f.get("classification"),
                f.get("severity"),
                f.get("confidence"),
                cvss.get("score"),
                cvss.get("rating"),
            )
        )
    return sorted(rows)


def test_demo_hosts_are_simulation_hosts_but_not_reserved():
    for host in SIMULATED_DEMO_HOSTS:
        assert is_simulation_host(host)
        assert not host.endswith(".test")
    # The reserved catalogue stays reserved-only; demo sites are a separate catalogue.
    assert all(s.hostname.endswith(".test") for s in SYNTHETIC_SCENARIOS)
    assert {s.hostname for s in DEMO_SCENARIOS} == set(SIMULATED_DEMO_HOSTS)


@pytest.mark.parametrize("scenario", DEMO_SCENARIOS, ids=lambda s: s.hostname)
def test_demo_site_is_repeatable_and_labelled_simulated(api, transport_hosts, scenario):
    api.use_runner(simulation_mode=True)

    first = api.run_simulated_demo(scenario.url)
    second = api.run_simulated_demo(scenario.url)

    # Repeatable: the same target yields the same findings and CVSS scores every run.
    assert _finding_signature(first) == _finding_signature(second)
    assert first["summary"]["overall_risk"] == second["summary"]["overall_risk"]

    # Clearly simulated, with the standing "never contacted" disclaimer.
    assert first["execution_mode"] == "simulated"
    assert "never contacted" in first["mode_notice"]
    for f in first["findings"]:
        if f["rule_id"] in ("WEB-SQLI-001", "WEB-XSS-001"):
            assert f["evidence"]["synthetic"] is True

    # Only the intended host ever reached the fake transport (no real/other host).
    assert set(transport_hosts) == {scenario.hostname}


def test_demo_sites_show_their_intended_findings(api):
    api.use_runner(simulation_mode=True)

    def rules(url: str) -> set[str]:
        return {f["rule_id"] for f in api.run_simulated_demo(url)["findings"]}

    sauce = rules("https://www.saucedemo.com/")
    assert "WEB-XSS-001" in sauce
    assert "WEB-SQLI-001" not in sauce
    assert {"WEB-HEADER-002", "WEB-HEADER-004"} <= sauce  # missing headers

    dbit = rules("https://www.dbit.edu.in/")
    assert "WEB-SQLI-001" not in dbit and "WEB-XSS-001" not in dbit  # header-only

    deque = rules("https://broken-workshop.dequelabs.com/")
    assert {"WEB-SQLI-001", "WEB-XSS-001"} <= deque


def test_demo_sites_listed_in_system_simulation_targets(api):
    api.use_runner(simulation_mode=True)
    info = api.client.get("/api/system").json()
    urls = {t["url"] for t in info["simulation_targets"]}
    assert {s.url for s in DEMO_SCENARIOS} <= urls
    assert all(
        is_simulation_host(normalize_target_url(t["url"]).hostname)
        for t in info["simulation_targets"]
    )
