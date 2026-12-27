"""Local lab: configuration, destination limits, approvals and sessions."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.config import Settings
from app.database import Base
from app.execution.target import normalize_target_url
from app.lab import (
    APPROVAL_LIFETIME,
    SESSION_LIFETIME,
    LabApprovalError,
    LabAuthorizationRegistry,
    LabDestinationPolicy,
    LabOrigin,
)
from app.lab_profile import (
    JUICE_SHOP,
    JUICE_SHOP_SQLI,
    LAB_PROFILES,
    LabProfile,
    ProfileRequest,
)
from app.models import Assessment, TargetApplication
from app.reconnaissance.contracts import MAX_LAB_REQUESTS, ReconnaissancePolicyError
from app.reconnaissance.policy import DestinationSafetyPolicy
from lab_support import ORIGIN, block_network


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    block_network(monkeypatch)


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def sessions(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'lab.db').as_posix()}")
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine)
    engine.dispose()


@pytest.fixture
def registry(sessions, clock):
    return LabAuthorizationRegistry(
        LabOrigin.parse(ORIGIN), JUICE_SHOP, sessions, clock=clock
    )


def add(sessions, *, url=ORIGIN, status="pending", mode="local_lab", profile="juice-shop-1"):
    with sessions() as session:
        target = TargetApplication(name="Lab", base_url=url)
        session.add(target)
        session.flush()
        assessment = Assessment(
            target_application_id=target.id,
            status=status,
            execution_mode=mode,
            lab_profile=profile,
        )
        session.add(assessment)
        session.commit()
        return assessment.id


def set_status(sessions, assessment_id, status):
    with sessions() as session:
        session.get(Assessment, assessment_id).status = status
        session.commit()


def started(registry, sessions):
    assessment_id = add(sessions)
    registry.approve(assessment_id)
    lab_session = registry.consume(assessment_id)
    set_status(sessions, assessment_id, "running")
    return assessment_id, lab_session


def code_of(call) -> str:
    with pytest.raises(ReconnaissancePolicyError) as error:
        call()
    return error.value.code.value


# --- configuration -----------------------------------------------------------------


@pytest.mark.parametrize("value", [None, "", "   "])
def test_lab_mode_is_off_by_default(value):
    env = {} if value is None else {"LAB_TARGET_ORIGIN": value}
    assert Settings.from_env(env).lab_target_origin is None


def test_a_literal_loopback_origin_is_accepted():
    settings = Settings.from_env({"LAB_TARGET_ORIGIN": ORIGIN})
    assert settings.lab_target_origin == ORIGIN


@pytest.mark.parametrize(
    "value",
    [
        "http://localhost:3000",
        "http://127.0.0.1",
        "http://127.0.0.1:0",
        "http://127.0.0.1:65536",
        "http://127.0.0.1:03000",
        "http://127.0.0.1:\u0663000",
        "http://127.0.0.1:3000/",
        "http://127.0.0.1:3000/rest",
        "http://127.0.0.1:3000?x=1",
        "http://127.0.0.1:3000#x",
        "http://user@127.0.0.1:3000",
        "http://127.0.0.1:3000@example.com",
        "http://127.0.0.1.example.com:3000",
        "http://127.0.0.2:3000",
        "http://127.1:3000",
        "http://2130706433:3000",
        "http://0x7f000001:3000",
        "http://0.0.0.0:3000",
        "http://[::1]:3000",
        "http://[::ffff:127.0.0.1]:3000",
        "https://127.0.0.1:3000",
        "HTTP://127.0.0.1:3000",
        "http://10.0.0.5:3000",
        "http://192.168.1.10:3000",
        "http://169.254.169.254:80",
        "http://93.184.216.34:80",
        "http://example.com:3000",
        "http://127.0.0.1:3000,http://127.0.0.1:3001",
        "http://127.0.0.1:3000\nhttp://example.com:1",
        "true",
    ],
)
def test_any_other_origin_stops_startup(value):
    with pytest.raises(ValueError, match="LAB_TARGET_ORIGIN must look like"):
        Settings.from_env({"LAB_TARGET_ORIGIN": value})


# --- destination -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (ORIGIN, True),
        (ORIGIN + "/", True),
        (ORIGIN + "/rest", False),
        (ORIGIN + "/?q=1", False),
        (ORIGIN + "/#x", False),
        ("http://127.0.0.1:3001", False),
        ("https://127.0.0.1:3000", False),
        ("http://localhost:3000", False),
        ("http://user:pass@127.0.0.1:3000", False),
        ("http://example.com:3000", False),
        ("not a url", False),
    ],
)
def test_only_the_exact_origin_is_a_lab_target(url, expected):
    assert LabOrigin.parse(ORIGIN).is_target(url) is expected


@pytest.mark.parametrize(
    ("url", "addresses"),
    [
        (ORIGIN, ()),
        (ORIGIN, ("127.0.0.2",)),
        (ORIGIN, ("127.0.0.1", "10.0.0.1")),
        (ORIGIN, ("93.184.216.34",)),
        ("http://127.0.0.1:3001", ("127.0.0.1",)),
        ("http://169.254.169.254:3000", ("127.0.0.1",)),
        ("http://example.com:3000", ("127.0.0.1",)),
    ],
)
def test_the_lab_policy_refuses_other_destinations(url, addresses):
    policy = LabDestinationPolicy(LabOrigin.parse(ORIGIN))
    assert (
        code_of(lambda: policy.validate(normalize_target_url(url), addresses))
        == "unsafe_destination"
    )


def test_the_default_policy_still_refuses_loopback():
    target = normalize_target_url(ORIGIN)
    code = code_of(lambda: DestinationSafetyPolicy().validate(target, ("127.0.0.1",)))
    assert code == "unsafe_destination"


# --- profile -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    ["", "x", "//example.com", "/a?q=1", "/a#b", "/../x", "/a b", "/%2e", "/a\r\nX: 1",
     "http://example.com/", "@example.com", "/a//b", "/a\n"],
)
def test_a_profile_path_must_be_plain(path):
    with pytest.raises(ValueError):
        ProfileRequest("x", path, "text/html")


def test_the_profile_has_only_two_requests_without_input():
    assert [r.target for r in JUICE_SHOP.requests] == [
        "/rest/admin/application-version",
        "/",
    ]


@pytest.mark.parametrize("value", [None, "", "  ", "juice-shop-1"])
def test_the_default_profile_sends_no_test_input(value):
    env = {} if value is None else {"LAB_PROFILE": value}
    assert Settings().lab_profile == Settings.from_env(env).lab_profile == "juice-shop-1"
    assert LAB_PROFILES["juice-shop-1"] is JUICE_SHOP
    assert JUICE_SHOP.sql_injection is None


def test_test_input_must_be_chosen_by_its_exact_name():
    settings = Settings.from_env({"LAB_PROFILE": "juice-shop-sqli-1"})
    assert LAB_PROFILES[settings.lab_profile] is JUICE_SHOP_SQLI
    # The profile alone does not turn the lab on.
    assert settings.lab_target_origin is None
    for value in ("sqli", "JUICE-SHOP-SQLI-1", "juice-shop-sqli-2", "true", "/etc/x"):
        with pytest.raises(ValueError, match="LAB_PROFILE"):
            Settings.from_env({"LAB_PROFILE": value})


@pytest.mark.parametrize(
    "value",
    [
        "", "'", "apple''", "apple'--", "apple';", "apple' OR 1=1", "apple')) UNION SELECT 1--",
        "apple%' AND '1%'='1'", "apple%' AND '1%'='1--", "apple%' OR '1%'='1", "%' AND '1%'='1",
        "apple%' AND '10%'='1", "apple%' AND (SELECT 1)='1", "Apple", "apple\n", "apple&x=1",
        "apple%' AND '\u0661%'='1", "a" * 21,
    ],
)  # fmt: skip
def test_no_other_kind_of_input_fits_a_profile(value):
    with pytest.raises(ValueError):
        ProfileRequest("x", "/search", "application/json", search=("q", value))


@pytest.mark.parametrize("name", ["", "q=1&x", "q ", "Q", "q\n"])
def test_a_parameter_name_must_be_plain(name):
    with pytest.raises(ValueError):
        ProfileRequest("x", "/search", "application/json", search=(name, "apple"))


def test_a_profile_with_test_input_names_its_versions():
    assert JUICE_SHOP_SQLI.supported_versions == {"20.5.0"}
    with pytest.raises(ValueError):
        LabProfile("x", "X", JUICE_SHOP.identity, JUICE_SHOP.page, "m", lambda _body: None,
                   sql_injection=JUICE_SHOP_SQLI.sql_injection)  # fmt: skip


@pytest.mark.parametrize(
    "body",
    [b"", b"{}", b"[]", b"null", b'{"version":5}', b'{"version":"<b>"}', b"\xff",
     b'{"version":"1.2.3 extra"}', pytest.param(b"[" * 100_000, id="deep")],
)
def test_an_unknown_identity_reply_gives_no_version(body):
    assert JUICE_SHOP.read_version(body) is None


# --- approvals ---------------------------------------------------------------------


def test_an_approval_is_used_exactly_once(registry, sessions):
    assessment_id = add(sessions)
    registry.approve(assessment_id)
    # Close only the session: registry.revoke() would also remove the approval.
    registry.consume(assessment_id).revoke()
    with pytest.raises(LabApprovalError):
        registry.consume(assessment_id)


def test_an_approval_expires(registry, sessions, clock):
    assessment_id = add(sessions)
    registry.approve(assessment_id)
    clock.advance(APPROVAL_LIFETIME.total_seconds())
    with pytest.raises(LabApprovalError, match="has expired"):
        registry.consume(assessment_id)


def test_an_approval_covers_one_assessment(registry, sessions):
    approved, other = add(sessions), add(sessions)
    registry.approve(approved)
    with pytest.raises(LabApprovalError):
        registry.consume(other)
    assert registry.consume(approved).assessment_id == approved


@pytest.mark.parametrize(
    "values",
    [
        {"status": "running"},
        {"status": "completed"},
        {"status": "failed"},
        {"mode": "simulated", "profile": None},
        {"profile": "another-profile"},
        {"url": "http://127.0.0.1:3001"},
        {"url": "http://example.com:3000"},
    ],
)
def test_other_assessments_cannot_be_approved(registry, sessions, values):
    with pytest.raises(LabApprovalError):
        registry.approve(add(sessions, **values))


def test_a_missing_assessment_cannot_be_approved(registry):
    with pytest.raises(LabApprovalError):
        registry.approve(999)


def test_only_one_session_is_open_and_the_refused_approval_survives(registry, sessions):
    first, second = add(sessions), add(sessions)
    registry.approve(first)
    registry.approve(second)
    registry.consume(first)
    with pytest.raises(LabApprovalError, match="is running"):
        registry.consume(second)
    registry.revoke(first)
    assert registry.consume(second).assessment_id == second


def test_closing_a_session_does_not_free_the_lab_while_its_run_is_active(
    registry, sessions, clock
):
    first, _ = started(registry, sessions)
    second = add(sessions)
    session = registry.begin(first)
    registry.revoke(first)
    registry.approve(second)
    with pytest.raises(LabApprovalError, match="still stopping"):
        registry.consume(second)

    # No amount of time frees the lab: only the end of the run does.
    clock.advance(timedelta(days=1).total_seconds())
    registry.approve(second)
    with pytest.raises(LabApprovalError, match="still stopping"):
        registry.consume(second)
    registry.finish(session)
    assert registry.consume(second).assessment_id == second


@pytest.mark.parametrize("end", ["revoke", "expire"])
def test_a_run_that_never_began_frees_the_lab_and_cannot_begin_later(
    registry, sessions, clock, end
):
    first, _ = started(registry, sessions)
    second = add(sessions)
    if end == "revoke":
        registry.revoke(first)
    else:
        clock.advance(SESSION_LIFETIME.total_seconds())
    registry.approve(second)
    registry.consume(second)
    assert registry.begin(first) is None
    assert registry.begin(second) is not None


def test_a_run_begins_once_and_only_its_own_end_frees_the_lab(registry, sessions):
    first, _ = started(registry, sessions)
    old = registry.begin(first)
    assert registry.begin(first) is None
    registry.finish(old)
    assert registry.begin(first) is None

    second, _ = started(registry, sessions)
    current = registry.begin(second)
    registry.finish(old)  # A late, repeated report must not free the new run.
    assert current.is_open
    third = add(sessions)
    registry.approve(third)
    with pytest.raises(LabApprovalError, match="is running"):
        registry.consume(third)


def test_an_unconfirmed_connection_keeps_the_lab_busy(registry, sessions, clock):
    first, _ = started(registry, sessions)
    second = add(sessions)
    session = registry.begin(first)
    session.connection_open = True
    registry.finish(session)
    assert not session.is_open
    clock.advance(timedelta(days=1).total_seconds())
    registry.approve(second)
    for _ in range(2):  # The refusal keeps the approval each time.
        with pytest.raises(LabApprovalError, match="still stopping"):
            registry.consume(second)
    assert second in registry._approvals


def test_a_new_registry_knows_no_earlier_approval(registry, sessions):
    """This is what a backend restart does."""
    assessment_id = add(sessions)
    registry.approve(assessment_id)
    fresh = LabAuthorizationRegistry(registry.origin, JUICE_SHOP, sessions)
    with pytest.raises(LabApprovalError):
        fresh.consume(assessment_id)


# --- sessions ----------------------------------------------------------------------


def test_every_request_is_checked_and_counted(registry, sessions):
    _, session = started(registry, sessions)
    for _ in range(MAX_LAB_REQUESTS):
        session.authorize_request(registry.origin, JUICE_SHOP.page)
    code = code_of(lambda: session.authorize_request(registry.origin, JUICE_SHOP.page))
    assert code == "request_budget_exhausted"
    assert session.request_count == MAX_LAB_REQUESTS


def test_unlisted_requests_and_other_origins_are_refused(registry, sessions):
    _, session = started(registry, sessions)
    unlisted = ProfileRequest("page", "/admin", "text/html")
    lookalike = ProfileRequest("page", "/", "text/html")
    other = LabOrigin.parse("http://127.0.0.1:3001")
    for origin, request in (
        (registry.origin, unlisted),
        (registry.origin, lookalike),
        (other, JUICE_SHOP.page),
    ):
        assert code_of(lambda: session.authorize_request(origin, request)) == "scope_denied"
    assert session.request_count == 0


def test_the_default_session_refuses_every_test_request(registry, sessions):
    _, session = started(registry, sessions)
    for request in JUICE_SHOP_SQLI.sql_injection.requests:
        code = code_of(lambda: session.authorize_request(registry.origin, request))
        assert code == "scope_denied"
    assert session.request_count == 0


def test_a_session_ends_with_time(registry, sessions, clock):
    assessment_id, session = started(registry, sessions)
    session.authorize_request(registry.origin, JUICE_SHOP.identity)
    clock.advance(SESSION_LIFETIME.total_seconds())
    code = code_of(lambda: session.authorize_request(registry.origin, JUICE_SHOP.page))
    assert code == "authorization_expired"
    assert registry.session_for(assessment_id) is None


def test_a_session_never_outlives_its_approval(registry, sessions, clock):
    assessment_id = add(sessions)
    approval = registry.approve(assessment_id)
    clock.advance(APPROVAL_LIFETIME.total_seconds() - 1)
    assert registry.consume(assessment_id).expires_at == approval.expires_at


@pytest.mark.parametrize("status", ["pending", "failed", "completed"])
def test_a_session_ends_when_the_assessment_is_not_running(registry, sessions, status):
    assessment_id, session = started(registry, sessions)
    set_status(sessions, assessment_id, status)
    code = code_of(lambda: session.authorize_request(registry.origin, JUICE_SHOP.page))
    assert code == "cancelled"


def test_a_stopped_registry_allows_no_request(registry, sessions):
    _, session = started(registry, sessions)
    registry.stop()
    code = code_of(lambda: session.authorize_request(registry.origin, JUICE_SHOP.page))
    assert code == "cancelled"
    assert session.request_count == 0


@pytest.mark.parametrize("stop", ["revoke", "revoke_all"])
def test_a_revoked_session_allows_nothing(registry, sessions, stop):
    assessment_id, session = started(registry, sessions)
    registry.revoke(assessment_id) if stop == "revoke" else registry.revoke_all()
    code = code_of(lambda: session.authorize_request(registry.origin, JUICE_SHOP.page))
    assert code == "cancelled"
    assert registry.session_for(assessment_id) is None


def test_revoking_another_assessment_changes_nothing(registry, sessions):
    assessment_id, session = started(registry, sessions)
    registry.revoke(assessment_id + 1)
    session.authorize_request(registry.origin, JUICE_SHOP.page)


def test_a_database_failure_stops_the_session(registry, sessions):
    _, session = started(registry, sessions)

    def broken():
        raise RuntimeError("database is gone")

    session._is_running = broken
    code = code_of(lambda: session.authorize_request(registry.origin, JUICE_SHOP.page))
    assert code == "cancelled"
