"""Local lab assessments through the real API, runner, database and reports.

The network is replaced by httpx.MockTransport, and the database is temporary.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
import json
import logging
import signal
import threading

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

import app.main as main_module
from app.assessment_runner import (
    create_default_assessment_runner,
    recover_interrupted_assessments,
)
from app.database import Base, get_db
from app.main import app, get_assessment_runner
from app.models import Assessment, utc_now
from app.reconnaissance.browser_transport import BrowserXssProbe
from app.reconnaissance.transport import FakeReconnaissanceTransport
from lab_support import (
    BODY_SECRET,
    CONFIRMATION,
    ORIGIN,
    VERSION_PATH,
    LabApp,
    block_network,
    page_reply,
    reply,
    version_reply,
)
from test_lab_transport import SlowWire

SIMULATED_URL = "https://missing-headers.test/"


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    block_network(monkeypatch)


class Api:
    def __init__(self, tmp_path) -> None:
        self.engine = create_engine(
            f"sqlite:///{(tmp_path / 'lab.db').as_posix()}",
            connect_args={"check_same_thread": False},
        )
        event.listen(
            self.engine, "connect", lambda c, _: c.execute("PRAGMA foreign_keys=ON")
        )
        Base.metadata.create_all(self.engine)
        self.sessions = sessionmaker(bind=self.engine, autoflush=False)
        self.lab = LabApp()
        self.client = TestClient(app, base_url="http://127.0.0.1:8000")
        self.use_runner()

    def use_runner(self, origin: str | None = ORIGIN, **kwargs) -> None:
        self.runner = create_default_assessment_runner(
            self.sessions,
            simulation_mode=True,
            lab_target_origin=origin,
            lab_http_transport=self.lab.transport,
            **kwargs,
        )
        app.dependency_overrides[get_assessment_runner] = lambda: self.runner

    def create(self, url: str = ORIGIN) -> int:
        target = self.client.post("/api/targets", json={"name": "T", "base_url": url})
        created = self.client.post(f"/api/targets/{target.json()['id']}/assessments")
        assert created.status_code == 201
        return created.json()["id"]

    def approve(self, assessment_id: int, headers=None, **changes):
        payload = {"origin": ORIGIN, "confirmation": CONFIRMATION, **changes}
        return self.client.post(
            f"/api/assessments/{assessment_id}/lab-approval",
            json=payload,
            headers=headers,
        )

    def start(self, assessment_id: int):
        return self.client.post(f"/api/assessments/{assessment_id}/start")

    def get(self, assessment_id: int, suffix: str = ""):
        return self.client.get(f"/api/assessments/{assessment_id}{suffix}")

    def run(self, url: str = ORIGIN) -> dict:
        assessment_id = self.create(url)
        if url == ORIGIN:
            assert self.approve(assessment_id).status_code == 201
        assert self.start(assessment_id).status_code == 200
        return self.get(assessment_id).json()


@pytest.fixture
def api(tmp_path):
    api = Api(tmp_path)

    def database():
        with api.sessions() as session:
            yield session

    app.dependency_overrides[get_db] = database
    yield api
    app.dependency_overrides.clear()
    api.engine.dispose()


# --- a complete run ----------------------------------------------------------------


def test_a_complete_lab_run(api):
    result = api.run()
    assert result["status"] == "completed"
    assert result["outcome"] == "findings_detected"
    assert result["execution_mode"] == "local_lab"
    assert result["lab_profile"] == "juice-shop-1"
    assert result["target_version"] == "17.1.1"
    assert api.lab.paths == [VERSION_PATH, "/"]
    assert {r.method for r in api.lab.requests} == {"GET"}
    assert {str(r.url.copy_with(path="/")) for r in api.lab.requests} == {ORIGIN + "/"}

    findings = api.get(result["id"], "/findings").json()
    assert {(f["rule_id"], f["status"]) for f in findings} == {
        ("WEB-TRANSPORT-001", "confirmed_observation"),
        ("WEB-HEADER-002", "confirmed_observation"),
    }
    assert {f["execution_mode"] for f in findings} == {"local_lab"}
    assert all("synthetic" not in (f["evidence"] or "") for f in findings)


def test_modes_stay_separate_everywhere(api):
    lab = api.run()
    simulated = api.run(SIMULATED_URL)
    assert simulated["execution_mode"] == "simulated"
    assert simulated["lab_profile"] is simulated["target_version"] is None

    modes = {a["id"]: a["execution_mode"] for a in api.client.get("/api/assessments").json()}
    assert modes == {lab["id"]: "local_lab", simulated["id"]: "simulated"}
    for finding in api.client.get("/api/findings").json():
        assert finding["execution_mode"] == modes[finding["assessment_id"]]

    for assessment_id, mode, notice, other in (
        (lab["id"], "local_lab", "LOCAL LAB ASSESSMENT", "SIMULATED ASSESSMENT"),
        (simulated["id"], "simulated", "SIMULATED ASSESSMENT", "LOCAL LAB ASSESSMENT"),
    ):
        report = api.get(assessment_id, "/report").json()
        exported = api.get(assessment_id, "/report/export?format=json").json()
        markdown = api.get(assessment_id, "/report/export?format=markdown").text
        assert report["execution_mode"] == exported["execution_mode"] == mode
        assert report["mode_notice"].startswith(notice)
        assert exported["mode_notice"] == report["mode_notice"]
        assert notice in markdown and other not in markdown + json.dumps(exported)
        assert f"`{mode}`" in markdown


def test_unevaluated_checks_are_named_and_never_look_clean(api):
    api.lab.replies["/"] = lambda: page_reply(
        **{"content-security-policy": "default-src 'self'; frame-ancestors 'none'"}
    )
    result = api.run()
    with api.sessions() as session:
        # The HTTP finding is always there, so remove it to get an empty report.
        session.execute(text("DELETE FROM vulnerability_findings"))
        session.commit()
    report = api.get(result["id"], "/report").json()
    assert report["findings"] == []
    assert report["summary"]["overall_risk"] == "unknown"
    assert len(report["not_evaluated"]) == 2
    assert "browser-based XSS" in report["summary"]["risk_description"]
    markdown = api.get(result["id"], "/report/export?format=markdown").text
    assert markdown.count("**Not Evaluated**") == 2


def test_simulated_reports_have_no_lab_text(api):
    report = api.get(api.run(SIMULATED_URL)["id"], "/report").json()
    assert report["not_evaluated"] == []
    assert "Not evaluated" not in report["summary"]["risk_description"]
    assert api.lab.requests == []


def test_page_text_headers_and_secrets_stay_in_memory(api, caplog):
    caplog.set_level(logging.DEBUG)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    result = api.run()
    outputs = [
        api.get(result["id"], suffix).text
        for suffix in (
            "",
            "/findings",
            "/report",
            "/report/export?format=json",
            "/report/export?format=markdown",
        )
    ]
    with api.engine.connect() as connection:
        outputs += [
            str(connection.execute(text(f"SELECT * FROM {table.name}")).all())
            for table in Base.metadata.sorted_tables
        ]
    outputs.append(caplog.text)
    for secret in (BODY_SECRET, "COOKIE-SECRET", "HEADER-SECRET", VERSION_PATH):
        assert all(secret not in output for output in outputs), secret


# --- approval ----------------------------------------------------------------------


def test_nothing_is_sent_without_an_approval(api):
    assessment_id = api.create()
    response = api.start(assessment_id)
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "approval_missing"
    assert api.get(assessment_id).json()["status"] == "pending"
    assert api.lab.requests == []


def test_an_approval_starts_one_assessment_once(api):
    first, second = api.create(), api.create()
    api.approve(first)
    assert api.start(second).status_code == 409
    assert api.start(first).status_code == 200
    assert api.start(first).json()["detail"]["code"] == "approval_already_used"
    assert api.approve(first).json()["detail"]["code"] == "assessment_not_approvable"
    assert len(api.lab.requests) == 2


def test_every_refusal_has_its_own_code(api):
    def code(response):
        return response.json()["detail"]["code"]

    assessment_id = api.create()
    foreign = api.approve(assessment_id, headers={"Origin": "https://evil.example"})
    assert (foreign.status_code, code(foreign)) == (403, "approval_not_local")
    wrong = api.approve(assessment_id, origin="http://127.0.0.1:1")
    assert code(wrong) == "lab_address_mismatch"

    api.approve(assessment_id)
    registry = api.runner.lab_registry
    registry._clock = lambda: utc_now() + timedelta(minutes=6)
    assert code(api.start(assessment_id)) == "approval_expired"
    assert code(api.start(assessment_id)) == "approval_missing"
    assert api.get(assessment_id).json()["status"] == "pending"
    api.use_runner(None)
    assert code(api.start(assessment_id)) == "lab_not_configured"
    assert api.lab.requests == []


def test_the_approval_reply_names_what_was_approved(api):
    body = api.approve(api.create()).json()
    assert body["origin"] == ORIGIN
    assert body["application"] == "OWASP Juice Shop"
    assert body["max_requests"] == 10


@pytest.mark.parametrize(
    ("changes", "status"),
    [
        ({"origin": "http://127.0.0.1:3001"}, 409),
        ({"origin": "http://localhost:3000"}, 409),
        ({"origin": ORIGIN + "/"}, 409),
        ({"confirmation": "yes"}, 422),
        ({"confirmation": True}, 422),
        ({"path": "/admin"}, 422),
        ({"payload": "' OR 1=1"}, 422),
    ],
)
def test_an_approval_cannot_say_anything_else(api, changes, status):
    assessment_id = api.create()
    assert api.approve(assessment_id, **changes).status_code == status
    assert api.start(assessment_id).status_code == 409
    assert api.lab.requests == []


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": "https://evil.example"},
        {"Origin": "null"},
        {"Host": "evil.example"},
        {"Host": "127.0.0.1.evil.example:8000"},
        {"Host": "127.0.0.1:8000@evil.example"},
    ],
)
def test_another_website_cannot_approve(api, headers):
    assessment_id = api.create()
    assert api.approve(assessment_id, headers=headers).status_code == 403
    assert api.start(assessment_id).status_code == 409


def test_the_dashboard_address_can_approve(api):
    headers = {"Origin": "http://127.0.0.1:5173", "Host": "localhost:8000"}
    assert api.approve(api.create(), headers=headers).status_code == 201


@pytest.mark.parametrize("content_type", ["text/plain", "", "application/x-www-form-urlencoded"])
def test_an_approval_must_be_json(api, content_type):
    response = api.client.post(
        f"/api/assessments/{api.create()}/lab-approval",
        content=json.dumps({"origin": ORIGIN, "confirmation": CONFIRMATION}),
        headers={"content-type": content_type},
    )
    assert response.status_code == 415


def test_simulated_and_missing_assessments_cannot_be_approved(api):
    assert api.approve(api.create(SIMULATED_URL)).status_code == 409
    assert api.approve(999).status_code == 404


# --- scope -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:3001",
        "http://localhost:3000",
        "http://127.0.0.1:3000/rest",
        "http://10.0.0.5:3000",
        "http://192.168.1.10:3000",
        "http://169.254.169.254/latest/meta-data/",
        "http://example.com:3000",
    ],
)
def test_other_addresses_never_become_lab_targets(api, url):
    assessment_id = api.create(url)
    assert api.get(assessment_id).json()["execution_mode"] == "simulated"
    assert api.approve(assessment_id).status_code == 409
    api.start(assessment_id)
    assert api.get(assessment_id).json()["error_code"] == "authorization_denied"
    assert api.lab.requests == []


def test_a_changed_target_is_not_contacted(api):
    assessment_id = api.create()
    api.approve(assessment_id)
    with api.sessions() as session:
        session.execute(
            text("UPDATE target_applications SET base_url = 'http://example.com:3000'")
        )
        session.commit()
    api.start(assessment_id)
    result = api.get(assessment_id).json()
    assert (result["status"], result["error_code"]) == ("failed", "authorization_denied")
    assert api.lab.requests == []


# --- failures and stops ------------------------------------------------------------


def refused():
    raise httpx.ConnectError("refused")


@pytest.mark.parametrize(
    ("path", "answer", "code", "requests"),
    [
        (VERSION_PATH, refused, "lab_unreachable", 1),
        (VERSION_PATH, lambda: reply(404), "target_not_recognized", 1),
        (VERSION_PATH, lambda: reply(body=b"<html>"), "target_not_recognized", 1),
        (VERSION_PATH, lambda: version_reply("<b>"), "target_not_recognized", 1),
        (VERSION_PATH, lambda: reply(302, headers={"location": "/x"}), "target_not_recognized", 1),
        ("/", lambda: reply(body=b"<title>Other</title>"), "target_not_recognized", 2),
        ("/", lambda: reply(500), "target_not_recognized", 2),
        ("/", lambda: reply(body=b"x" * 300_000), "response_too_large", 2),
        ("/", refused, "lab_unreachable", 2),
    ],
)
def test_a_failed_run_never_becomes_a_simulation(
    api, monkeypatch, path, answer, code, requests
):
    async def forbidden(*_args, **_kwargs):
        raise AssertionError("The simulated transport was used")

    monkeypatch.setattr(FakeReconnaissanceTransport, "get_metadata", forbidden)
    api.lab.replies[path] = answer
    result = api.run()
    assert (result["status"], result["error_code"]) == ("failed", code)
    assert result["execution_mode"] == "local_lab"
    assert len(api.lab.requests) == requests
    assert api.get(result["id"], "/findings").json() == []
    markdown = api.get(result["id"], "/report/export?format=markdown").text
    assert "LOCAL LAB ASSESSMENT" in markdown and "**UNKNOWN**" in markdown
    # Naming only two checks here would suggest that the others were made.
    report = api.get(result["id"], "/report").json()
    assert report["not_evaluated"] == ["all security checks (the rules did not run)"]
    # The approval is gone, but the lab is free for the next run.
    assert api.runner.lab_registry.session_for(result["id"]) is None


def test_marking_a_run_as_failed_stops_it(api):
    assessment_id = api.create()
    api.approve(assessment_id)

    def cancel(_request):
        response = api.client.post(f"/api/assessments/{assessment_id}/fail")
        # The session ends at once, not only when it next reads the database.
        session = api.runner.lab_registry.session_for(assessment_id)
        seen.append((response.status_code, session))

    seen = []
    api.lab.before_reply = cancel
    api.start(assessment_id)
    assert seen == [(200, None)]
    result = api.get(assessment_id).json()
    assert (result["status"], result["error_code"]) == ("failed", "cancelled")
    markdown = api.get(assessment_id, "/report/export?format=markdown").text
    assert "The run was stopped" in markdown
    assert api.lab.paths == [VERSION_PATH]
    assert api.get(assessment_id, "/findings").json() == []


def test_an_expired_session_stops_a_run(api):
    assessment_id = api.create()
    api.approve(assessment_id)
    registry = api.runner.lab_registry

    def expire(_request):
        registry._session.expires_at = utc_now() - timedelta(seconds=1)

    api.lab.before_reply = expire
    api.start(assessment_id)
    result = api.get(assessment_id).json()
    assert (result["status"], result["error_code"]) == ("failed", "authorization_expired")
    assert api.lab.paths == [VERSION_PATH]


def test_the_total_time_limit_stops_a_run(api):
    api.use_runner(timeout_seconds=0.05)  # shorter than the pause between requests
    result = api.run()
    assert result["outcome"] == "execution_timed_out"
    assert api.lab.paths == [VERSION_PATH]


def test_only_one_lab_run_at_a_time(api):
    first, second = api.create(), api.create()
    api.approve(first)
    api.approve(second)
    answers = []

    def code(answer):
        return answer.json()["detail"]["code"]

    api.lab.before_reply = lambda _request: answers.append(api.start(second))
    api.start(first)
    assert {code(answer) for answer in answers} == {"lab_busy"}
    assert api.get(second).json()["status"] == "pending"
    api.lab.before_reply = lambda _request: None
    assert api.start(second).status_code == 200


class HeldTransport(httpx.AsyncBaseTransport):
    """Keep every request open until ``release`` is set, and count the open ones."""

    def __init__(self, lab: LabApp) -> None:
        self.lab = lab
        self.sent = asyncio.Event()
        self.release = asyncio.Event()
        self.open = self.most_open = 0

    async def handle_async_request(self, request):
        self.open += 1
        self.most_open = max(self.most_open, self.open)
        self.sent.set()
        try:
            await self.release.wait()
            return await self.lab.transport.handle_async_request(request)
        finally:
            self.open -= 1


@pytest.mark.anyio
@pytest.mark.parametrize("anyio_backend", ["asyncio"])
async def test_a_stopped_run_keeps_the_lab_until_its_request_has_ended(api):
    first, second = api.create(), api.create()
    held = HeldTransport(api.lab)
    api.runner = create_default_assessment_runner(
        api.sessions, lab_target_origin=ORIGIN, lab_http_transport=held
    )
    api.approve(first)
    api.approve(second)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app), base_url="http://127.0.0.1:8000"
    ) as client:

        async def post(assessment_id, action):
            return await client.post(f"/api/assessments/{assessment_id}/{action}")

        # This transport returns only after the background run has ended.
        first_run = asyncio.create_task(post(first, "start"))
        await asyncio.wait_for(held.sent.wait(), 5)
        assert (await post(first, "fail")).status_code == 200

        second_run = asyncio.create_task(post(second, "start"))
        # Without the refusal, the second run would open its request here.
        await asyncio.wait({second_run}, timeout=0.5)
        most_open = held.most_open
        held.release.set()
        refused_start = await second_run
        await first_run
        assert most_open == 1
        assert refused_start.status_code == 409
        assert refused_start.json()["detail"]["code"] == "lab_busy"
        assert api.get(second).json()["status"] == "pending"
        assert api.lab.paths == [VERSION_PATH]

        # The approval of the second assessment is still there.
        assert (await post(second, "start")).status_code == 200
    assert held.most_open == 1
    assert api.lab.paths == [VERSION_PATH, VERSION_PATH, "/"]
    stopped, completed = api.get(first).json(), api.get(second).json()
    assert (stopped["status"], stopped["error_code"]) == ("failed", "cancelled")
    assert completed["status"] == "completed"


@pytest.mark.anyio
@pytest.mark.parametrize("anyio_backend", ["asyncio"])
@pytest.mark.parametrize("close_error", [None, OSError("close failed")])
async def test_a_run_cancelled_twice_frees_the_lab_only_after_closing(api, close_error):
    wire = SlowWire("headers", close_error=close_error)
    first, second = api.create(), api.create()
    api.runner = create_default_assessment_runner(
        api.sessions, lab_target_origin=ORIGIN, lab_http_transport=wire.transport()
    )
    api.approve(first)
    api.approve(second)
    registry = api.runner.lab_registry
    registry.consume(first)
    with api.sessions() as session:
        session.get(Assessment, first).status = "running"
        session.commit()
    run = asyncio.create_task(api.runner.run_assessment(first))
    await asyncio.wait_for(wire.reached.wait(), 5)
    run.cancel()
    await asyncio.sleep(0.01)
    run.cancel()
    while not run.done():
        assert api.start(second).json()["detail"]["code"] == "lab_busy"
        await asyncio.sleep(0)
    assert api.get(first).json()["status"] != "completed"
    if close_error is not None:
        assert api.start(second).json()["detail"]["code"] == "lab_busy"
        assert api.get(second).json()["status"] == "pending"
        return
    assert run.cancelled()
    assert wire.open == 0
    assert registry.consume(second).assessment_id == second


def test_the_lab_is_free_after_every_kind_of_end(api, monkeypatch):
    def crash(*_args):
        raise RuntimeError("unexpected")

    assert api.run()["status"] == "completed"
    api.lab.replies[VERSION_PATH] = refused
    assert api.run()["error_code"] == "lab_unreachable"
    api.lab.replies[VERSION_PATH] = version_reply
    with monkeypatch.context() as patch:
        patch.setattr(api.runner, "_timeout_seconds", 0.05)
        assert api.run()["outcome"] == "execution_timed_out"
    with monkeypatch.context() as patch:
        patch.setattr(api.runner, "_lab_pipeline", crash)
        with pytest.raises(RuntimeError):
            api.run()
    assert api.run()["status"] == "completed"


def test_the_lab_is_free_after_a_failed_start(api, monkeypatch):
    first, second = api.create(), api.create()
    api.approve(first)
    api.approve(second)

    def broken(**_kwargs):
        raise HTTPException(status_code=500, detail="database is gone")

    with monkeypatch.context() as patch:
        patch.setattr(main_module, "transition_assessment", broken)
        assert api.start(first).status_code == 500
    assert api.lab.requests == []
    assert api.start(first).json()["detail"]["code"] == "approval_missing"
    assert api.start(second).status_code == 200
    assert api.get(second).json()["status"] == "completed"


@pytest.mark.parametrize("origin", [None, "http://127.0.0.1:3999"])
def test_a_lab_assessment_needs_its_original_setting(api, origin):
    assessment_id = api.create()
    api.approve(assessment_id)
    api.use_runner(origin)  # the backend was restarted with another setting
    assert api.approve(assessment_id).status_code == 409
    assert api.start(assessment_id).status_code == 409
    result = api.get(assessment_id).json()
    assert (result["status"], result["execution_mode"]) == ("pending", "local_lab")
    assert api.lab.requests == []


@pytest.mark.anyio
@pytest.mark.parametrize("anyio_backend", ["asyncio"])
@pytest.mark.parametrize("origin", [None, ORIGIN])
async def test_the_runner_itself_requires_a_session(api, origin):
    """Even a row that is already running gets no request and no synthetic result."""
    assessment_id = api.create()
    api.use_runner(origin)
    with api.sessions() as session:
        session.get(Assessment, assessment_id).status = "running"
        session.commit()
    outcome = await api.runner.run_assessment(assessment_id)
    assert (outcome.status, outcome.error_code) == ("failed", "authorization_denied")
    assert api.lab.requests == []


def test_a_restart_marks_the_run_as_interrupted(api):
    assessment_id = api.create()
    with api.sessions() as session:
        session.get(Assessment, assessment_id).status = "running"
        session.commit()
    recover_interrupted_assessments(api.sessions)
    result = api.get(assessment_id).json()
    assert (result["error_code"], result["execution_mode"]) == ("interrupted", "local_lab")


def test_a_lab_run_cannot_be_completed_by_hand(api):
    assessment_id = api.create()
    with api.sessions() as session:
        session.get(Assessment, assessment_id).status = "running"
        session.commit()
    path = f"/api/assessments/{assessment_id}/complete"
    assert api.client.post(path).status_code == 409


# --- lab mode off ------------------------------------------------------------------


def test_everything_is_simulated_while_the_lab_is_off(api):
    api.use_runner(None)
    assessment_id = api.create()
    assert api.get(assessment_id).json()["execution_mode"] == "simulated"
    assert api.approve(assessment_id).status_code == 409
    api.start(assessment_id)
    assert api.get(assessment_id).json()["error_code"] == "authorization_denied"
    assert api.client.get("/api/system").json()["local_lab"] is None
    assert api.lab.requests == []


def test_the_system_page_data_names_the_lab(api):
    system = api.client.get("/api/system").json()
    assert system["local_lab"] == {
        "origin": ORIGIN,
        "application": "OWASP Juice Shop",
        "profile": "juice-shop-1",
        "requests": [f"GET {VERSION_PATH}", "GET /"],
        "max_requests": 10,
        "approval_seconds": 300,
        "confirmation": CONFIRMATION,
    }
    assert system["execution_mode"] == "simulated"
    assert system["live_scanning_available"] is False


def test_startup_uses_the_setting_and_shutdown_ends_the_session(monkeypatch):
    built = {}
    real = create_default_assessment_runner

    def create(**kwargs):
        built.update(kwargs)
        return real(**kwargs)

    settings = main_module.settings
    monkeypatch.setattr(main_module, "create_default_assessment_runner", create)
    monkeypatch.setattr(
        main_module, "settings", type(settings)(lab_target_origin=ORIGIN)
    )
    monkeypatch.setattr(app.state, "assessment_runner", None, raising=False)
    revoked = []
    with TestClient(app):
        assert built["lab_target_origin"] == ORIGIN
        assert built["lab_profile"] == "juice-shop-1"
        registry = app.state.assessment_runner.lab_registry
        monkeypatch.setattr(registry, "revoke_all", lambda: revoked.append(True))
    assert revoked == [True]


def test_a_stop_signal_ends_a_run_before_the_server_exits(api, monkeypatch):
    """uvicorn waits for running work first, so the shutdown code comes too late."""
    monkeypatch.setattr(app.state, "assessment_runner", api.runner, raising=False)
    received = threading.Event()
    previous = signal.signal(signal.SIGINT, lambda *_args: received.set())
    own_handler = signal.getsignal(signal.SIGINT)
    try:

        async def serve():
            async with main_module.lifespan(app):
                assessment_id = api.create()
                api.approve(assessment_id)

                def interrupt(_request):
                    signal.raise_signal(signal.SIGINT)
                    assert received.wait(5)  # The server still gets the signal.

                api.lab.before_reply = interrupt
                run = asyncio.create_task(
                    asyncio.to_thread(api.start, assessment_id)
                )
                # Python runs signal handlers in the main thread. Like uvicorn, wake
                # up regularly: on Linux a sleeping loop would not notice the signal.
                while not run.done():
                    await asyncio.sleep(0.01)
                await run
                return assessment_id

        assessment_id = asyncio.run(serve())
        assert signal.getsignal(signal.SIGINT) is own_handler
    finally:
        signal.signal(signal.SIGINT, previous)
    assert api.lab.paths == [VERSION_PATH]
    result = api.get(assessment_id).json()
    assert (result["status"], result["error_code"]) == ("failed", "cancelled")


# --- browser XSS profile: capability pre-flight --------------------------------------


def _code(response):
    return response.json()["detail"]["code"]


def test_browser_profile_refuses_when_runtime_absent(api, monkeypatch):
    # The browser profile is selected but the optional runtime is missing.
    api.use_runner(lab_profile="juice-shop-xss-1")
    monkeypatch.setattr(BrowserXssProbe, "is_available", staticmethod(lambda: False))
    assessment_id = api.create()
    assert api.approve(assessment_id).status_code == 201

    response = api.start(assessment_id)
    assert response.status_code == 409
    assert _code(response) == "lab_browser_unavailable"

    # No run started, and the one-use approval was NOT consumed.
    assert api.get(assessment_id).json()["status"] == "pending"
    assert api.lab.requests == []
    registry = api.runner.lab_registry
    assert assessment_id in registry._approvals  # approval preserved for a later retry
    assert registry.session_for(assessment_id) is None  # no session was opened


def test_browser_refusal_keeps_earlier_refusals_ahead_of_it(api, monkeypatch):
    # The pre-flight sits after the existing checks: configuration and already-started
    # both still win, so the new refusal never masks them.
    api.use_runner(lab_profile="juice-shop-xss-1")
    monkeypatch.setattr(BrowserXssProbe, "is_available", staticmethod(lambda: False))

    # Already-started (non-pending) still reports its own code, not the browser one.
    started = api.create()
    api.approve(started)
    with api.sessions() as s:
        s.get(Assessment, started).status = "completed"
        s.commit()
    assert _code(api.start(started)) == "approval_already_used"

    # Lab not configured still wins over the browser pre-flight.
    pending = api.create()
    api.approve(pending)
    api.use_runner(None)
    assert _code(api.start(pending)) == "lab_not_configured"
    assert api.lab.requests == []


def test_non_browser_profiles_unaffected_when_runtime_absent(api, monkeypatch):
    # With the browser runtime reported absent, the default (non-browser) profile is
    # untouched: it approves, starts and completes exactly as before.
    monkeypatch.setattr(BrowserXssProbe, "is_available", staticmethod(lambda: False))
    result = api.run()
    assert result["status"] == "completed"
    assert result["execution_mode"] == "local_lab"
    assert result["lab_profile"] == "juice-shop-1"


def test_simulated_assessments_unaffected_when_runtime_absent(api, monkeypatch):
    monkeypatch.setattr(BrowserXssProbe, "is_available", staticmethod(lambda: False))
    simulated = api.run(SIMULATED_URL)
    assert simulated["status"] == "completed"
    assert simulated["execution_mode"] == "simulated"


# --- browser XSS profile: report accuracy (not_evaluated) ---------------------------


from app.execution_mode import checks_not_evaluated  # noqa: E402
from app.reconnaissance.browser_transport import DriveResult  # noqa: E402


def test_checks_not_evaluated_distinguishes_browser_run_from_unconfigured():
    # 1. XSS profile, rules ran -> browser XSS WAS evaluated (narrow scope), not blanket.
    xss = checks_not_evaluated("local_lab", rules_ran=True, lab_profile="juice-shop-xss-1")
    assert not any("needs a browser" in line for line in xss)
    assert any("cross-site scripting in any input other than q of #/search" == line for line in xss)
    assert "SQL injection (no test input is sent)" in xss  # no SQLi test in this profile

    # 3. HTTP-only default profile -> XSS still not evaluated (unchanged).
    default = checks_not_evaluated("local_lab", rules_ran=True, lab_profile="juice-shop-1")
    assert any("needs a browser" in line for line in default)

    # HTTP-only SQLi profile -> SQLi narrowed, XSS still not evaluated (unchanged).
    sqli = checks_not_evaluated("local_lab", rules_ran=True, lab_profile="juice-shop-sqli-1")
    assert any("needs a browser" in line for line in sqli)
    assert any(line.startswith("SQL injection in any input other than") for line in sqli)

    # 2. Rules did not run (browser unavailable/failed) -> never claims XSS evaluated.
    not_ran = checks_not_evaluated("local_lab", rules_ran=False, lab_profile="juice-shop-xss-1")
    assert not_ran == ("all security checks (the rules did not run)",)

    # Simulated mode -> unchanged (empty).
    assert checks_not_evaluated("simulated", rules_ran=True, lab_profile=None) == ()


def test_browser_profile_report_marks_xss_evaluated_without_a_real_browser(api, monkeypatch):
    # Force the capability gate open and inject a fake confirmed browser result, so the
    # full report path runs deterministically (no real Chromium, no live target).
    monkeypatch.setattr(BrowserXssProbe, "is_available", staticmethod(lambda: True))
    api.lab.replies[VERSION_PATH] = lambda: version_reply("20.5.0")

    async def fake_driver(origin, test, marker, timeout):
        return DriveResult(executed=True, returned_marker=marker, frame_authorized=True)

    api.use_runner(lab_profile="juice-shop-xss-1", lab_browser_driver=fake_driver)
    result = api.run()
    assert (result["lab_profile"], result["target_version"]) == ("juice-shop-xss-1", "20.5.0")

    report = api.get(result["id"], "/report").json()
    ne = report["not_evaluated"]
    assert not any("needs a browser" in x for x in ne)  # no longer falsely unevaluated
    assert any("cross-site scripting in any input other than q of #/search" == x for x in ne)
    assert "browser-based XSS" not in report["summary"]["risk_description"]

    findings = api.get(result["id"], "/findings").json()
    xss = [f for f in findings if f["rule_id"] == "WEB-XSS-001"]
    assert xss and xss[0]["status"] == "confirmed_observation"  # finding unchanged

    md = api.get(result["id"], "/report/export?format=markdown").text
    assert "needs a browser" not in md
    assert "any input other than q of #/search" in md
