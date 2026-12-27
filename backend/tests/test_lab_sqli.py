"""The live SQL injection test of the local lab, with mock HTTP only.

The stand-in application runs the search query on an in-memory SQLite table. No
test contacts Juice Shop, and every database is temporary.
"""

from __future__ import annotations

from datetime import timedelta
import json
import logging
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import text

from app.database import Base
from app.execution_mode import checks_not_evaluated
from app.lab_probes import (
    LabProbeResult,
    LabSignal,
    SearchReply,
    judge_test,
    read_search_reply,
)
from app.lab_profile import JUICE_SHOP_SQLI, LAB_PROFILES
from app.models import utc_now
from app.reconnaissance import lab_transport
from app.reconnaissance.contracts import MAX_LAB_REQUESTS, MAX_RESPONSE_BYTES
from app.reporting.evidence import describe_evidence
from app.vulnerability_detection import LabSqli001Rule
from lab_support import (
    BODY_SECRET,
    SEARCH_PATH,
    VERSION_PATH,
    json_reply,
    page_reply,
    product_search,
    reply,
    version_reply,
)
from test_lab_assessment import api, no_network  # noqa: F401 (pytest fixtures)

PROFILE = "juice-shop-sqli-1"
QUOTE = "apple'"
TRUE, FALSE = "apple%' AND '1%'='1", "apple%' AND '1%'='2"
TRUE_2, FALSE_2 = "apple%' AND '7%'='7", "apple%' AND '7%'='8"
SEARCHES = ["apple", "apple", QUOTE, TRUE, FALSE, TRUE_2, FALSE_2]
SYNTAX_ERROR = "SQLITE_ERROR: near \"'%'\": syntax error"


@pytest.fixture
def lab(api):  # noqa: F811
    api.lab.replies[VERSION_PATH] = lambda: version_reply("20.5.0")
    api.use_runner(lab_profile=PROFILE)
    return api


def searches(api) -> list[str]:  # noqa: F811
    return [
        request.url.params["q"]
        for request in api.lab.requests
        if request.url.path == SEARCH_PATH
    ]


def answer(api, special: dict, *, vulnerable=True) -> None:  # noqa: F811
    """Give some searches another answer: a reply, or a function that makes one."""

    def search(query):
        if query in special:
            return special[query]()
        return product_search(query, vulnerable=vulnerable)

    api.lab.search = search


def sql_finding(api, assessment_id) -> dict | None:  # noqa: F811
    report = api.get(assessment_id, "/report").json()
    found = [f for f in report["findings"] if f["rule_id"] == "WEB-SQLI-001"]
    assert len(found) <= 1
    return found[0] if found else None


def generic_error():
    return json_reply({"error": {"message": "A database error occurred"}}, 500)


# --- complete runs -----------------------------------------------------------------


def test_a_vulnerable_search_is_confirmed(lab):
    result = lab.run()
    assert (result["status"], result["outcome"]) == ("completed", "findings_detected")
    assert (result["lab_profile"], result["target_version"]) == (PROFILE, "20.5.0")
    assert [r.url.path for r in lab.lab.requests] == [VERSION_PATH, "/"] + [SEARCH_PATH] * 7
    assert searches(lab) == SEARCHES
    assert len(lab.lab.requests) == 9 <= MAX_LAB_REQUESTS
    for request in lab.lab.requests:
        assert (request.method, request.content) == ("GET", b"")
        assert (request.url.host, request.url.port) == ("127.0.0.1", 3000)
        assert not {"authorization", "cookie"} & set(request.headers)

    finding = sql_finding(lab, result["id"])
    assert finding["classification"] == "confirmed"
    assert (finding["confidence"], finding["severity"]) == ("high", "critical")
    assert finding["affected_component"] == f"http://127.0.0.1:3000{SEARCH_PATH}"
    assert finding["evidence"] == {
        "parameter": "q",
        "signal": "lab_sql_error_and_repeated_difference",
        "synthetic": False,
    }
    assert finding["evidence_summary"].startswith("Parameter q: A quote character caused")
    assert "synthetic" not in finding["evidence_summary"]
    assert "Simulated" not in finding["title"]


def test_a_parameterized_search_gives_no_finding_and_no_clean_report(lab):
    lab.lab.search = lambda query: product_search(query, vulnerable=False)
    result = lab.run()
    assert result["status"] == "completed"
    assert searches(lab) == SEARCHES
    assert sql_finding(lab, result["id"]) is None
    with lab.sessions() as session:
        # The HTTP finding is always there, so remove it to get an empty report.
        session.execute(text("DELETE FROM vulnerability_findings"))
        session.commit()
    report = lab.get(result["id"], "/report").json()
    assert report["summary"]["overall_risk"] == "unknown"
    assert report["not_evaluated"][0] == (
        "SQL injection in any input other than q of /rest/products/search"
    )
    assert "browser-based XSS" in report["not_evaluated"][1]


@pytest.mark.parametrize(
    ("special", "vulnerable", "classification", "confidence", "signal"),
    [
        # An error, even a clear one, is never enough.
        (
            {QUOTE: lambda: json_reply({"error": {"message": SYNTAX_ERROR}}, 500)},
            False, "potential", "medium", "lab_sql_error_only",
        ),
        # One pair that fits is not repeatable behaviour.
        (
            {TRUE_2: lambda: json_reply({"data": []})},
            True, "potential", "medium", "lab_sql_error_only",
        ),
        ({QUOTE: generic_error}, True, "potential", "medium", "lab_repeated_difference_only"),
        (
            {QUOTE: generic_error},
            False, "inconclusive", "low", "lab_test_reply_not_usable",
        ),
        (
            {TRUE: lambda: json_reply({"data": [{"id": 9}]})},
            False, "inconclusive", "low", "lab_replies_without_a_pattern",
        ),
        (
            {FALSE: lambda: reply(302, headers={"location": "http://example.com/"})},
            False, "inconclusive", "low", "lab_test_reply_not_usable",
        ),
    ],
)  # fmt: skip
def test_weaker_evidence_is_never_confirmed(
    lab, special, vulnerable, classification, confidence, signal
):
    answer(lab, special, vulnerable=vulnerable)
    finding = sql_finding(lab, lab.run()["id"])
    assert (finding["classification"], finding["confidence"]) == (classification, confidence)
    assert finding["evidence"]["signal"] == signal
    assert finding["evidence_summary"]
    assert finding["cvss"] is None
    assert searches(lab) == SEARCHES


@pytest.mark.parametrize(
    ("replies", "signal"),
    [
        ([{"data": []}, {"data": []}], "lab_normal_search_empty"),
        ([{"data": [{"id": 1}]}, {"data": [{"id": 2}]}], "lab_normal_search_unstable"),
        ([{"data": [{"id": 1}]}, {"data": "x"}], "lab_normal_search_not_usable"),
    ],
)
def test_no_test_input_is_sent_without_a_usable_normal_search(lab, replies, signal):
    remaining = list(replies)
    lab.lab.search = lambda _query: json_reply(remaining.pop(0))
    finding = sql_finding(lab, lab.run()["id"])
    assert finding["classification"] == "inconclusive"
    assert finding["evidence"]["signal"] == signal
    assert "no test input was sent" in finding["evidence_summary"]
    assert searches(lab) == ["apple", "apple"]


# --- what must come first ----------------------------------------------------------


@pytest.mark.parametrize("version", ["20.4.9", "20.5.1", "20.5.0-rc1", "17.1.1"])
def test_an_unsupported_version_stops_the_run_at_once(lab, version):
    lab.lab.replies[VERSION_PATH] = lambda: version_reply(version)
    result = lab.run()
    assert (result["status"], result["error_code"]) == ("failed", "target_not_recognized")
    assert lab.lab.paths == [VERSION_PATH]


@pytest.mark.parametrize(
    "page", [lambda: reply(body=b"<title>Other</title>"), lambda: reply(500)]
)
def test_another_application_gets_no_test_input(lab, page):
    lab.lab.replies["/"] = page
    result = lab.run()
    assert (result["status"], result["error_code"]) == ("failed", "target_not_recognized")
    assert lab.lab.paths == [VERSION_PATH, "/"]


def test_a_reply_from_another_address_stops_the_run(lab):
    peer = SimpleNamespace(get_extra_info=lambda _name: ("127.0.0.2", 3000))
    lab.lab.replies["/"] = lambda: reply(peer=peer)
    assert lab.run()["error_code"] == "unsafe_destination"
    assert searches(lab) == []


def test_nothing_is_sent_without_an_unused_approval(lab):
    assessment_id = lab.create()
    assert lab.start(assessment_id).json()["detail"]["code"] == "approval_missing"
    assert lab.lab.requests == []
    lab.approve(assessment_id)
    lab.start(assessment_id)
    assert lab.start(assessment_id).json()["detail"]["code"] == "approval_already_used"
    assert len(lab.lab.requests) == 9


def test_an_assessment_of_the_other_profile_cannot_be_approved(lab):
    with_test_input = lab.create()
    lab.use_runner()
    without = lab.create()
    assert lab.approve(with_test_input).json()["detail"]["code"] == "assessment_not_approvable"
    lab.use_runner(lab_profile=PROFILE)
    assert lab.approve(without).json()["detail"]["code"] == "assessment_not_approvable"
    assert lab.lab.requests == []


# --- stopping ----------------------------------------------------------------------


@pytest.mark.parametrize("last", range(1, 10))
@pytest.mark.parametrize("end", ["cancelled", "authorization_expired"])
def test_a_run_can_be_stopped_at_every_request(lab, last, end):
    assessment_id = lab.create()
    lab.approve(assessment_id)

    def stop(_request):
        if len(lab.lab.requests) != last:
            return
        if end == "cancelled":
            lab.client.post(f"/api/assessments/{assessment_id}/fail")
        else:
            session = lab.runner.lab_registry._session
            session.expires_at = utc_now() - timedelta(seconds=1)

    lab.lab.before_reply = stop
    lab.start(assessment_id)
    result = lab.get(assessment_id).json()
    assert (result["status"], result["error_code"]) == ("failed", end)
    assert len(lab.lab.requests) == last
    assert lab.get(assessment_id, "/findings").json() == []
    report = lab.get(assessment_id, "/report").json()
    assert report["not_evaluated"] == ["all security checks (the rules did not run)"]


@pytest.mark.parametrize("searches_done", range(1, 7))
def test_a_stop_between_two_requests_prevents_the_next_one(lab, monkeypatch, searches_done):
    """Here the reply is already read, so only the check before a request can stop it."""
    assessment_id = lab.create()
    lab.approve(assessment_id)

    def read_then_stop(*args):
        if len(searches(lab)) == searches_done:
            lab.client.post(f"/api/assessments/{assessment_id}/fail")
        return read_search_reply(*args)

    monkeypatch.setattr(lab_transport, "read_search_reply", read_then_stop)
    lab.start(assessment_id)
    assert lab.get(assessment_id).json()["error_code"] == "cancelled"
    assert searches(lab) == SEARCHES[:searches_done]


def raise_timeout():
    raise httpx.ReadTimeout("slow")


@pytest.mark.parametrize("query", ["apple", QUOTE, FALSE_2])
@pytest.mark.parametrize(
    ("special", "error_code"),
    [
        (raise_timeout, "lab_unreachable"),
        (lambda: reply(body=b"x" * (MAX_RESPONSE_BYTES + 1)), "response_too_large"),
    ],
)
def test_a_broken_test_request_fails_the_whole_run(lab, query, special, error_code):
    answer(lab, {query: special})
    result = lab.run()
    assert (result["status"], result["error_code"]) == ("failed", error_code)
    assert result["execution_mode"] == "local_lab"
    assert searches(lab)[-1] == query
    assert lab.get(result["id"], "/findings").json() == []


def test_a_test_without_a_result_is_an_error():
    with pytest.raises(RuntimeError):
        LabSqli001Rule(lambda: None).evaluate(None)


# --- outputs -----------------------------------------------------------------------


def test_the_operator_sees_every_input_before_approving(lab):
    system = lab.client.get("/api/system").json()
    shown = system["local_lab"]["requests"]
    assert system["local_lab"]["profile"] == PROFILE
    assert len(shown) == len(set(shown)) == 9
    assert shown[:2] == [f"GET {VERSION_PATH}", "GET /"]
    for line, query in zip(shown[2:], SEARCHES, strict=True):
        assert line.startswith(f"GET {SEARCH_PATH}?q={query} (")
    assert all("(test input: " in line for line in shown[4:])
    assert system["live_scanning_available"] is False


def test_the_active_rules_name_sql_injection_only_if_it_is_tested(lab):
    def rules():
        return [r["rule_id"] for r in lab.client.get("/api/system").json()["rules"]]

    for profile, expected in ((PROFILE, 1), ("juice-shop-1", 0)):
        lab.use_runner(lab_profile=profile)
        lab.runner._simulation_issuer = None  # simulation mode off
        assert rules().count("WEB-SQLI-001") == expected
        assert "WEB-XSS-001" not in rules()
        assert len(rules()) == 5 + expected


def test_replies_and_test_input_are_not_stored_or_exported(lab, caplog):
    caplog.set_level(logging.DEBUG)
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)
    result = lab.run()
    outputs = [
        lab.get(result["id"], suffix).text
        for suffix in (
            "",
            "/findings",
            "/report",
            "/report/export?format=json",
            "/report/export?format=markdown",
        )
    ]
    outputs.append(lab.client.get("/api/findings").text)
    with lab.engine.connect() as connection:
        outputs += [
            str(connection.execute(text(f"SELECT * FROM {table.name}")).all())
            for table in Base.metadata.sorted_tables
        ]
    outputs.append(caplog.text)
    for secret in (BODY_SECRET, "Apple", "apple", "SQLITE_ERROR", "AND '", "%27", "?q="):
        assert all(secret not in output for output in outputs), secret


def test_sql_injection_stays_unscored_in_every_output(lab):
    result = lab.run()
    note = (
        "Not scored \u2014 insufficient evidence to determine CVSS impact. The test shows "
        "that input changes a database query without a login, not which data could be "
        "read, changed or deleted."
    )
    exported = lab.get(result["id"], "/report/export?format=json").json()["findings"]
    listed = lab.client.get("/api/findings").json()
    found = [sql_finding(lab, result["id"])]
    found += [f for f in [*exported, *listed] if f["rule_id"] == "WEB-SQLI-001"]
    assert len(found) == 3
    assert all((f["cvss"], f["cvss_note"]) == (None, note) for f in found)
    markdown = lab.get(result["id"], "/report/export?format=markdown").text
    assert f"- **CVSS 3.1 Base Score**: {note}\n" in markdown
    assert "LOCAL LAB ASSESSMENT" in markdown and "SIMULATED ASSESSMENT" not in markdown


def test_simulated_sql_injection_does_not_change(lab):
    results = []
    for profile in ("juice-shop-1", PROFILE):
        lab.use_runner(lab_profile=profile)
        assessment_id = lab.run("https://sqli-confirmed.test/products")["id"]
        finding = sql_finding(lab, assessment_id)
        results.append({k: v for k, v in finding.items() if k not in {"id", "created_at"}})
    assert results[0] == results[1]
    assert results[0]["title"] == "SQL Injection in Simulated Response"
    assert results[0]["evidence"]["synthetic"] is True
    assert "whether a login is needed" in results[0]["cvss_note"]
    assert lab.lab.requests == []


def test_an_older_report_still_says_that_no_input_was_sent(lab):
    lab.use_runner()
    older = lab.run()["id"]
    before = lab.get(older, "/report").json()
    lab.use_runner(lab_profile=PROFILE)
    after = lab.get(older, "/report").json()
    assert before["not_evaluated"] == after["not_evaluated"]
    assert after["not_evaluated"][0] == "SQL injection (no test input is sent)"


def test_every_profile_says_what_it_did_not_test():
    for name, profile in LAB_PROFILES.items():
        sql, xss = checks_not_evaluated("local_lab", rules_ran=True, lab_profile=name)
        assert ("no test input is sent" in sql) == (profile.sql_injection is None)
        assert "cross-site scripting" in xss


def test_every_stored_signal_is_explained():
    for signal in set(LabSignal) - {LabSignal.NO_INFLUENCE}:
        assert describe_evidence({"parameter": "q", "signal": signal.value}), signal


# --- reading and judging replies ---------------------------------------------------

JSON = "application/json; charset=utf-8"


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        (SYNTAX_ERROR, True),
        ('SQLITE_ERROR: unrecognized token: "\'"', True),
        ("SQLITE_ERROR: no such table: Products", False),
        ("SQLITE_BUSY: database is locked", False),
        ("near \"x\": syntax error", False),
        ("SequelizeDatabaseError", False),
        ("You have a SQL syntax error", False),
        ("", False),
    ],
)
def test_only_a_known_syntax_error_counts(message, expected):
    as_json = json.dumps({"error": {"message": message}}).encode()
    assert read_search_reply(500, JSON, as_json) == SearchReply(sql_error=expected)
    as_html = f"<h2>{message.replace(chr(34), '&quot;')}</h2>".encode()
    assert read_search_reply(500, "text/html", as_html).sql_error is expected
    # The same text in a normal reply is content, not an error.
    assert read_search_reply(200, JSON, as_json) == SearchReply()


@pytest.mark.parametrize(
    ("status", "content_type", "body"),
    [
        (200, JSON, b"{"),
        (200, JSON, b"\xff"),
        pytest.param(200, JSON, b"[" * 100_000, id="deeply-nested"),
        (200, JSON, b"[]"),
        (200, JSON, b'{"data": null}'),
        (200, JSON, b'{"data": [1]}'),
        (200, JSON, b'{"data": [{"id": "1"}]}'),
        (200, JSON, b'{"data": [{"id": true}]}'),
        (200, "text/html", b'{"data": [{"id": 1}]}'),
        (200, None, b'{"data": [{"id": 1}]}'),
        (201, JSON, b'{"data": [{"id": 1}]}'),
        (302, JSON, b'{"data": [{"id": 1}]}'),
        (404, JSON, b'{"error": {"message": "SQLITE_ERROR: near \\"x\\": syntax error"}}'),
        (500, JSON, b'{"error": {"message": 5}}'),
        (500, JSON, b'{"error": null}'),
        (500, JSON, b"null"),
    ],
)
def test_an_unusable_reply_says_nothing(status, content_type, body):
    assert read_search_reply(status, content_type, body) == SearchReply()


def test_confirmation_needs_an_error_and_two_matching_pairs():
    normal, empty = SearchReply(products=(1, 3)), SearchReply(products=())
    error = SearchReply(sql_error=True)
    good = (normal, empty)
    bad = [(normal, normal), (empty, empty), (empty, normal), (error, empty), (normal, error)]
    confirmed = (LabProbeResult.CONFIRMED, LabSignal.ERROR_AND_DIFFERENCE)
    assert judge_test(normal, error, [good, good]) == confirmed
    for pairs in ([], [good], *([good, pair] for pair in bad), *([pair, good] for pair in bad)):
        assert judge_test(normal, error, pairs)[0] is LabProbeResult.POTENTIAL
        assert judge_test(normal, empty, pairs)[0] is LabProbeResult.INCONCLUSIVE
    assert judge_test(normal, empty, [good, good])[0] is LabProbeResult.POTENTIAL
    # An error for the test conditions as well is not a difference.
    assert judge_test(normal, error, [(error, error)] * 2)[0] is LabProbeResult.POTENTIAL
    negative = (LabProbeResult.NEGATIVE, LabSignal.NO_INFLUENCE)
    assert judge_test(normal, empty, [(empty, empty)] * 2) == negative
    assert judge_test(normal, normal, [(normal, normal)] * 2) == negative


def test_the_profile_names_the_inputs_used_in_these_tests():
    requests = JUICE_SHOP_SQLI.sql_injection.requests
    assert [r.search for r in requests] == [("q", query) for query in SEARCHES]
    assert {r.path for r in requests} == {SEARCH_PATH}
