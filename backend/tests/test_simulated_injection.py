"""SQL injection and XSS rules, driven only by synthetic page text.

No request is sent and no page is rendered. The shared fixtures block all network
access and use temporary databases.
"""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace

import pytest

from app.execution.target import normalize_target_url
from app.reconnaissance.transport import FakeReconnaissanceTransport
from app.reporting import describe_evidence, get_remediation_guidance, rule_to_severity
from app.reporting.contracts import FindingClassification, SeverityLevel
from app.reporting.service import calculate_overall_risk
from app.simulated_probes import (
    MAX_TEXT_LENGTH,
    XSS_PROBE_INPUT,
    ProbeFixture,
    ProbeSignal,
    ReflectionFixture,
    SqlInjectionFixture,
    analyse_fixture,
)
from app.simulation import SYNTHETIC_SCENARIOS
from app.vulnerability_detection import (
    DEFAULT_RULES,
    SIMULATION_RULES,
    FindingStatus,
    VulnerabilityDetector,
    VulnerabilityEvidence,
)
from test_assessment_reliability import (  # noqa: F401 (pytest fixtures)
    COMPLIANT,
    api,
    no_network,
    response,
    sessions,
)

PAGE = "<p>Blue kettle</p>"
EMPTY = "<p>Nothing found</p>"
ABOUT_SQL = "<p>How to fix a SQL syntax error in MySQL</p>"
MYSQL = "You have an error in your SQL syntax; check the manual for your MySQL server"


def sql(**pages) -> SqlInjectionFixture:
    pages = {
        "parameter": "id",
        "baseline": PAGE,
        "baseline_repeat": PAGE,
        "quote_page": EMPTY,
        "true_page": EMPTY,
        "false_page": EMPTY,
        **pages,
    }
    return SqlInjectionFixture(**pages)


def xss(page: str | None, **changes) -> ReflectionFixture:
    values = {"parameter": "q", "baseline": "<p>Search</p>", "page": page, **changes}
    return ReflectionFixture(**values)


def sql_result(fixture: SqlInjectionFixture) -> tuple[str, ProbeSignal]:
    (item,) = analyse_fixture(ProbeFixture((fixture,))).sql_injection
    return item.result.value, item.signal


def xss_result(fixture: ReflectionFixture) -> tuple[str, ProbeSignal]:
    (item,) = analyse_fixture(ProbeFixture((), (fixture,))).reflection
    return item.result.value, item.signal


def detect(fixture: ProbeFixture | None, **evidence):
    probes = None if fixture is None else analyse_fixture(fixture)
    findings = VulnerabilityDetector(SIMULATION_RULES).detect(
        VulnerabilityEvidence(
            **{
                "target_hostname": "site.test",
                "status_code": 200,
                "headers": COMPLIANT,
                "probes": probes,
                **evidence,
            }
        )
    )
    return [f for f in findings if f.rule_id in ("WEB-SQLI-001", "WEB-XSS-001")]


# --- SQL injection --------------------------------------------------------------


@pytest.mark.parametrize(
    ("pages", "result", "signal"),
    [
        (
            {"quote_page": MYSQL, "true_page": PAGE, "false_page": EMPTY},
            "confirmed",
            ProbeSignal.ERROR_AND_DIFFERENCE,
        ),
        ({"quote_page": MYSQL}, "potential", ProbeSignal.ERROR_ONLY),
        (
            {"quote_page": MYSQL, "true_page": None, "false_page": None},
            "potential",
            ProbeSignal.ERROR_ONLY,
        ),
        ({"true_page": PAGE}, "potential", ProbeSignal.DIFFERENCE_ONLY),
        ({}, "negative", ProbeSignal.NO_INFLUENCE),
        (
            {"quote_page": PAGE, "true_page": PAGE, "false_page": PAGE},
            "negative",
            ProbeSignal.NO_INFLUENCE,
        ),
        # An error that the normal page also shows was not caused by the input.
        (
            {"baseline": MYSQL, "baseline_repeat": MYSQL, "quote_page": MYSQL},
            "inconclusive",
            ProbeSignal.UNCLEAR_DIFFERENCE,
        ),
        (
            dict.fromkeys(
                ("baseline", "baseline_repeat", "quote_page", "true_page", "false_page"),
                MYSQL,
            ),
            "negative",
            ProbeSignal.NO_INFLUENCE,
        ),
        # Words about SQL are not a database error message.
        (
            {"quote_page": ABOUT_SQL},
            "inconclusive",
            ProbeSignal.UNCLEAR_DIFFERENCE,
        ),
        (
            dict.fromkeys(("quote_page", "true_page", "false_page"), ABOUT_SQL),
            "negative",
            ProbeSignal.NO_INFLUENCE,
        ),
        # Layout changes do not count as a different page.
        (
            {"baseline_repeat": "<p>Blue\n   kettle</p>"},
            "negative",
            ProbeSignal.NO_INFLUENCE,
        ),
        (
            {"baseline_repeat": EMPTY, "quote_page": MYSQL, "true_page": PAGE},
            "inconclusive",
            ProbeSignal.UNSTABLE_BASELINE,
        ),
        ({"true_page": "<p>A</p>"}, "inconclusive", ProbeSignal.UNCLEAR_DIFFERENCE),
        ({"baseline": None}, "inconclusive", ProbeSignal.MISSING_PAGES),
        ({"quote_page": None}, "inconclusive", ProbeSignal.MISSING_PAGES),
        ({"false_page": None}, "inconclusive", ProbeSignal.MISSING_PAGES),
    ],
)
def test_sql_injection_analysis(pages, result, signal):
    assert sql_result(sql(**pages)) == (result, signal)


@pytest.mark.parametrize(
    "error",
    [
        MYSQL,
        "org.postgresql.util.PSQLException: ERROR: unterminated quoted string at or near",
        'sqlite3.OperationalError: near "\'": syntax error',
        "Unclosed quotation mark after the character string ''.",
        "ORA-01756: quoted string not properly terminated",
    ],
)
def test_each_database_error_message_is_recognized(error):
    assert sql_result(sql(quote_page=f"<pre>{error}</pre>"))[1] is ProbeSignal.ERROR_ONLY


# --- cross-site scripting ---------------------------------------------------------

ENCODED = "&quot;&#x27;&gt;&lt;sentinelprobe&gt;"


@pytest.mark.parametrize(
    ("page", "result", "signal"),
    [
        (f"<p>{XSS_PROBE_INPUT}</p>", "confirmed", ProbeSignal.REFLECTED_ELEMENT),
        # The quote ends the attribute, so the rest becomes page markup.
        (
            f'<input value="{XSS_PROBE_INPUT}">',
            "confirmed",
            ProbeSignal.REFLECTED_ELEMENT,
        ),
        (
            "<input value=\"\"'&gt;&lt;sentinelprobe&gt;\">",
            "confirmed",
            ProbeSignal.REFLECTED_ATTRIBUTE,
        ),
        (
            f'<script>var q = "{XSS_PROBE_INPUT}";</script>',
            "confirmed",
            ProbeSignal.REFLECTED_SCRIPT,
        ),
        (
            f"<script>var q = `{XSS_PROBE_INPUT}`;</script>",
            "potential",
            ProbeSignal.REFLECTED_UNCLEAR,
        ),
        (
            "<script>var q = \"\\\"'><sentinelprobe>\";</script>",
            "potential",
            ProbeSignal.REFLECTED_UNCLEAR,
        ),
        (
            f"<!-- {XSS_PROBE_INPUT} -->",
            "potential",
            ProbeSignal.REFLECTED_UNCLEAR,
        ),
        (
            f"<textarea>{XSS_PROBE_INPUT}</textarea>",
            "potential",
            ProbeSignal.REFLECTED_UNCLEAR,
        ),
        (
            f"<title>{XSS_PROBE_INPUT}</title><p>ok</p>",
            "potential",
            ProbeSignal.REFLECTED_UNCLEAR,
        ),
        (
            f'<a href="{ENCODED}">x</a>',
            "potential",
            ProbeSignal.REFLECTED_UNCLEAR,
        ),
        ("<p>x</p>\"'><sentinelprobe", "potential", ProbeSignal.REFLECTED_UNCLEAR),
        (f"<p>{ENCODED}</p>", "negative", ProbeSignal.ENCODED),
        (f"<textarea>{ENCODED}</textarea>", "negative", ProbeSignal.ENCODED),
        (f'<input value="{ENCODED}">', "negative", ProbeSignal.ENCODED),
        ("<p>Nothing</p>", "negative", ProbeSignal.NOT_REFLECTED),
        (None, "inconclusive", ProbeSignal.MISSING_PAGES),
        # The worst context decides, whatever the order.
        (
            f"<p>{ENCODED}</p><!-- {XSS_PROBE_INPUT} --><p>{XSS_PROBE_INPUT}</p>",
            "confirmed",
            ProbeSignal.REFLECTED_ELEMENT,
        ),
        (
            f"<p>{ENCODED}</p><!-- {XSS_PROBE_INPUT} -->",
            "potential",
            ProbeSignal.REFLECTED_UNCLEAR,
        ),
    ],
)
def test_reflection_analysis(page, result, signal):
    assert xss_result(xss(page)) == (result, signal)


@pytest.mark.parametrize("content_type", ["application/json", "text/plain; charset=utf-8"])
def test_reflection_outside_html_is_not_reported(content_type):
    fixture = xss(XSS_PROBE_INPUT, content_type=content_type)
    assert xss_result(fixture) == ("negative", ProbeSignal.NOT_HTML)


def test_marker_in_the_normal_page_is_inconclusive():
    fixture = xss(f"<p>{XSS_PROBE_INPUT}</p>", baseline="<p>SentinelProbe docs</p>")
    assert xss_result(fixture) == ("inconclusive", ProbeSignal.MARKER_IN_BASELINE)


# --- rules --------------------------------------------------------------------------


@pytest.mark.parametrize("fixture", [None, ProbeFixture()])
def test_no_synthetic_pages_is_inconclusive_and_never_clean(fixture):
    findings = detect(fixture)
    assert [f.rule_id for f in findings] == ["WEB-SQLI-001", "WEB-XSS-001"]
    assert {f.status for f in findings} == {FindingStatus.INSUFFICIENT_EVIDENCE}
    assert "was not run" in describe_evidence(findings[0].evidence)


def test_each_parameter_gets_its_own_finding():
    names = ("token", "session", "id", "sort")
    unsafe = {"quote_page": MYSQL, "true_page": PAGE}
    fixture = ProbeFixture(
        (
            *(sql(parameter=name, **unsafe) for name in names[:3]),
            sql(parameter="sort", quote_page=MYSQL),
            sql(parameter="safe"),
        ),
        (xss("<p>no</p>"),),
    )
    findings = detect(fixture)
    assert len({f.finding_id for f in findings}) == 4
    assert sorted(f.status.value for f in findings) == [
        *["confirmed_observation"] * 3,
        "suspected_vulnerability",
    ]
    assert detect(fixture) == findings


def test_sensitive_parameter_names_are_withheld():
    (finding,) = detect(
        ProbeFixture((sql(parameter="token", quote_page=MYSQL),), (xss("<p>no</p>"),))
    )
    assert "parameter" not in finding.evidence
    assert "withheld name" in describe_evidence(finding.evidence)


def test_a_policy_is_noted_but_does_not_clear_xss():
    fixture = ProbeFixture((sql(),), (xss(f"<p>{XSS_PROBE_INPUT}</p>"),))
    (with_policy,) = detect(fixture)
    (without_policy,) = detect(fixture, headers={})
    assert with_policy.status == without_policy.status
    assert with_policy.status == FindingStatus.CONFIRMED_OBSERVATION
    assert "may limit the effect" in describe_evidence(with_policy.evidence)
    assert "Policy" not in describe_evidence(without_policy.evidence)
    (inconclusive,) = detect(ProbeFixture((sql(),), (xss(None),)))
    assert "Policy" not in describe_evidence(inconclusive.evidence)


def test_header_evidence_is_explained():
    findings = VulnerabilityDetector().detect(
        VulnerabilityEvidence(
            target_hostname="site.test", target_scheme="http", target_port=80,
            status_code=200, headers={},
        )
    )
    texts = [describe_evidence(f.evidence) for f in findings]
    assert "The x-content-type-options header was missing." in texts
    assert "The target address uses HTTP without encryption." in texts
    assert None not in texts
    assert describe_evidence(None) is None
    assert describe_evidence({"raw": "x", "signal": ["y"], "status": "other"}) is None


def test_default_rules_are_unchanged():
    assert [rule.rule_id for rule in DEFAULT_RULES] == [
        "WEB-TRANSPORT-001",
        "WEB-HEADER-001",
        "WEB-HEADER-002",
        "WEB-HEADER-003",
        "WEB-HEADER-004",
    ]


@pytest.mark.parametrize(
    ("rule_id", "severity"), [("WEB-SQLI-001", "critical"), ("WEB-XSS-001", "high")]
)
def test_severity_and_guidance_are_registered(rule_id, severity):
    guidance = get_remediation_guidance(f"REM-2C/v1/{rule_id}", rule_id)
    assert rule_to_severity(rule_id).value == guidance.severity.value == severity
    assert "Manual" not in guidance.title


def test_every_reported_signal_has_an_explanation():
    silent = {
        ProbeSignal.NO_INFLUENCE,
        ProbeSignal.ENCODED,
        ProbeSignal.NOT_REFLECTED,
        ProbeSignal.NOT_HTML,
    }
    for signal in set(ProbeSignal) - silent:
        assert "Parameter id: " in describe_evidence(
            {"signal": signal.value, "parameter": "id"}
        )


# --- boundaries -----------------------------------------------------------------------


@pytest.mark.parametrize("hostname", ["example.com", "test", "site.test.example.com"])
def test_page_text_is_limited_to_reserved_hosts(hostname):
    with pytest.raises(ValueError, match=r"reserved \.test"):
        FakeReconnaissanceTransport(probe_fixtures={hostname: ProbeFixture()})


@pytest.mark.parametrize("hostname", ["a.test", "www.saucedemo.com"])
def test_page_text_allows_reserved_and_allowlisted_demo_hosts(hostname):
    # A reserved .test host and an allowlisted demo host are both accepted.
    FakeReconnaissanceTransport(probe_fixtures={hostname: ProbeFixture()})


@pytest.mark.parametrize(
    "values",
    [
        {"parameter": "<b>"},
        {"parameter": ""},
        {"baseline": "x" * (MAX_TEXT_LENGTH + 1)},
        {"baseline": b"bytes"},
    ],
)
def test_invalid_fixtures_are_rejected(values):
    with pytest.raises(ValueError):
        sql(**values)


def test_fixture_text_is_not_in_its_representation():
    assert "kettle" not in repr(sql())
    assert "sentinelprobe" not in repr(xss(XSS_PROBE_INPUT))


def test_scenarios_use_reserved_hosts_and_unique_names():
    hosts = [s.hostname for s in SYNTHETIC_SCENARIOS]
    assert len(set(hosts)) == len(hosts)
    for scenario in SYNTHETIC_SCENARIOS:
        target = normalize_target_url(scenario.url)
        assert target.hostname == scenario.hostname
        assert target.hostname.endswith(".test")


# --- through the real API ---------------------------------------------------------------


def run_simulated(api, url: str) -> dict:  # noqa: F811
    api.use_runner(simulation_mode=True)
    _, assessment_id = api.create(url)
    api.start(assessment_id)
    return api.report(assessment_id)


@pytest.mark.parametrize(
    ("host", "rule_id", "category", "severity", "explanation"),
    [
        ("sqli-confirmed", "WEB-SQLI-001", "sql_injection", "critical", "Parameter id:"),
        ("xss-confirmed", "WEB-XSS-001", "cross_site_scripting", "high", "Parameter q:"),
    ],
)
def test_confirmed_finding_reaches_every_output(
    api, host, rule_id, category, severity, explanation  # noqa: F811
):
    report = run_simulated(api, f"https://{host}.test/page")
    (finding,) = report["findings"]
    assert (finding["rule_id"], finding["category"]) == (rule_id, category)
    assert (finding["severity"], finding["confidence"]) == (severity, "high")
    assert finding["classification"] == "confirmed"
    assert finding["evidence_summary"].startswith(explanation)
    assert "not from a real website" in finding["evidence_summary"]
    assert "in Simulated Response" in finding["title"]
    assert [r["reference"] for r in report["recommendations"]] == [f"REM-2C/v1/{rule_id}"]

    (listed,) = api.client.get("/api/findings").json()
    assert listed["category"] == category
    assert listed["evidence_summary"] == finding["evidence_summary"]
    assert listed["remediation_title"] == finding["remediation"]["title"]

    base = f"/api/assessments/{report['assessment_id']}/report/export?format="
    markdown = api.client.get(base + "markdown").text
    assert "SIMULATED ASSESSMENT" in markdown
    assert "**Evidence Summary:** Parameter" in markdown
    exported = api.client.get(base + "json").json()["findings"][0]
    assert exported["evidence_summary"] == finding["evidence_summary"]


def test_simulated_xss_full_chain(api, no_network):  # noqa: F811
    """End-to-end, API-driven: register -> run -> findings -> report -> export,
    for the confirmed simulated reflected-XSS scenario. ``no_network`` makes any
    real socket or urllib call fail, so the whole chain runs on the fake transport."""
    api.use_runner(simulation_mode=True)

    # 1. Target registration and assessment creation.
    target_id, assessment_id = api.create(
        "https://xss-confirmed.test/search", name="XSS full-chain"
    )
    assert target_id > 0

    # 2. Assessment execution and completed status, in simulated mode.
    started = api.start(assessment_id)
    assert started["status"] == "completed"
    assert started["execution_mode"] == "simulated"

    report = api.report(assessment_id)
    assert report["assessment_id"] == assessment_id
    # 4. Simulated execution mode and disclaimer on the report itself.
    assert report["execution_mode"] == "simulated"
    assert report["mode_notice"].startswith("SIMULATED ASSESSMENT")

    (finding,) = report["findings"]
    # 3. WEB-XSS-001 finding and confirmed classification.
    assert finding["rule_id"] == "WEB-XSS-001"
    assert finding["category"] == "cross_site_scripting"
    assert finding["classification"] == "confirmed"
    assert finding["status"] == "confirmed_observation"
    assert "in Simulated Response" in finding["title"]
    assert "not from a real website" in finding["evidence_summary"]

    # 5. Sentinel High severity (the tool's own rating, separate from CVSS).
    assert finding["severity"] == "high"

    # 6. CVSS 3.1 score 6.1, Medium rating, vector and scenario-based note.
    cvss = finding["cvss"]
    assert cvss["version"] == "3.1"
    assert cvss["score"] == 6.1
    assert cvss["rating"] == "Medium"
    assert cvss["vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    assert finding["cvss_note"].startswith("Scenario-based estimate")

    # 7. Finding persistence and dashboard aggregation, with execution mode.
    (persisted,) = api.client.get(
        f"/api/assessments/{assessment_id}/findings"
    ).json()
    assert persisted["rule_id"] == "WEB-XSS-001"
    assert persisted["execution_mode"] == "simulated"

    (listed,) = api.client.get("/api/findings").json()
    assert listed["rule_id"] == "WEB-XSS-001"
    assert listed["category"] == "cross_site_scripting"
    assert listed["execution_mode"] == "simulated"

    base = f"/api/assessments/{assessment_id}/report/export?format="
    # 8. Markdown export contains the XSS finding and the simulation disclaimer.
    markdown = api.client.get(base + "markdown").text
    assert "Reflected Cross-Site Scripting in Simulated Response" in markdown
    assert "SIMULATED ASSESSMENT" in markdown
    assert "6.1 Medium" in markdown

    # 9. JSON export contains the XSS finding and the simulation disclaimer.
    exported = api.client.get(base + "json").json()
    assert exported["execution_mode"] == "simulated"
    assert exported["mode_notice"].startswith("SIMULATED ASSESSMENT")
    (exported_finding,) = exported["findings"]
    assert exported_finding["rule_id"] == "WEB-XSS-001"
    assert exported_finding["cvss"]["score"] == 6.1

    # 10. No external network activity: reaching here means the no_network guard
    # (socket.getaddrinfo / create_connection / urllib.urlopen all raise) was
    # never tripped, so every step ran on the fake, offline transport.


def test_page_text_never_leaves_the_analyser(api, sessions, caplog):  # noqa: F811
    caplog.set_level(logging.DEBUG)
    texts = []
    for scenario in SYNTHETIC_SCENARIOS:
        report = run_simulated(api, scenario.url)
        base = f"/api/assessments/{report['assessment_id']}/report/export?format="
        texts += [json.dumps(report), *(api.client.get(base + f).text for f in ("json", "markdown"))]
    texts += [api.client.get(p).text for p in ("/api/findings", "/api/system", "/api/targets")]
    with sessions() as session:
        raw = session.connection().connection.driver_connection
        texts += ["\n".join(raw.iterdump()), caplog.text]
    for text in texts:
        for secret in ("Blue kettle", "OperationalError", "sentinelprobe", "Enter a word"):
            assert secret not in text


def test_unlisted_test_host_is_unknown_for_injection_checks(api):  # noqa: F811
    report = run_simulated(api, "https://unlisted.test/")
    inconclusive = {
        f["rule_id"] for f in report["findings"] if f["classification"] == "inconclusive"
    }
    assert inconclusive == {"WEB-SQLI-001", "WEB-XSS-001"}


def test_ordinary_hosts_stay_denied_and_never_reach_the_rules(api):  # noqa: F811
    report = run_simulated(api, "https://example.com/products")
    assert report["error_code"] == "authorization_denied"
    assert report["findings"] == []


def test_injection_rules_are_off_outside_simulation_mode(api):  # noqa: F811
    report = api.run_approved("https://sqli-confirmed.test/products", response(COMPLIANT))
    assert report["findings"] == []
    assert report["summary"]["overall_risk"] == "none"
    api.use_runner()
    assert len(api.client.get("/api/system").json()["rules"]) == 5


def test_only_the_fake_transport_can_supply_page_text():
    from test_reconnaissance import recon_request, run_recon

    class OtherTransport:
        async def get_metadata(self, target, *, max_response_bytes):
            return response({})

        def get_probe_fixture(self, target):
            raise AssertionError("Page text was requested from another transport")

    result, _ = run_recon(recon_request(), OtherTransport())
    assert result.probe_evidence is None


def test_a_page_that_only_a_quote_changes_is_not_clean():
    broken = "<h1>500 Internal Server Error</h1>"
    expected = ("inconclusive", ProbeSignal.UNCLEAR_DIFFERENCE)
    assert sql_result(sql(quote_page=broken)) == expected
    same = {"true_page": PAGE, "false_page": PAGE}
    assert sql_result(sql(quote_page=broken, **same)) == expected
    assert sql_result(sql(quote_page=PAGE, **same))[0] == "negative"


def test_text_about_a_database_is_not_a_database_error():
    page = "<p>The PostgreSQL manual has a chapter about error codes</p>"
    assert sql_result(sql(quote_page=page))[0] != "potential"
    page = "<p>PostgreSQL query failed: ERROR: syntax error</p>"
    assert sql_result(sql(quote_page=page))[0] == "potential"


@pytest.mark.parametrize("content_type", ["", "image/svg+xml", "text/xml", "x/unknown"])
def test_types_that_can_run_scripts_are_not_clean_and_not_proof(content_type):
    page = f"<svg>{XSS_PROBE_INPUT}</svg>"
    result = xss_result(xss(page, content_type=content_type))
    assert result == ("potential", ProbeSignal.REFLECTED_UNCLEAR)
    encoded = "<svg>&lt;sentinelprobe&gt;</svg>"
    assert xss_result(xss(encoded, content_type=content_type))[0] == "negative"


@pytest.mark.parametrize(
    ("severity", "expected"),
    [("critical", "critical"), ("low", "low"), ("informational", "unknown")],
)
def test_unresolved_checks_are_never_reported_as_no_risk(severity, expected):
    def item(classification, level):
        return SimpleNamespace(classification=classification, severity=level)

    confirmed = item(FindingClassification.CONFIRMED, SeverityLevel(severity))
    open_check = item(FindingClassification.INCONCLUSIVE, SeverityLevel.CRITICAL)
    risk, text = calculate_overall_risk(
        "completed", "findings_detected", [confirmed, open_check]
    )
    assert risk.value == expected
    if expected != "critical":
        assert "inconclusive or need manual review" in text
    _, text = calculate_overall_risk("completed", "findings_detected", [confirmed])
    assert "inconclusive" not in text
