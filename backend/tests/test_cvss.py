"""CVSS v3.1 base scores: the calculation, the choice for each rule and every output.

Expected scores were taken from FIRST, not from the code under test. Shared
fixtures block all network access and use temporary databases.
"""

from __future__ import annotations

import hashlib
from itertools import product

import pytest
from sqlalchemy import event, select

from app.models import Assessment, TargetApplication, VulnerabilityFindingRecord, utc_now
from app.reporting import CvssScore, assess_cvss, rule_to_severity
from app.reporting.cvss import RULE_CVSS, RuleCvss, _roundup
from app.vulnerability_detection import RuleId
from test_assessment_reliability import (  # noqa: F401 (pytest fixtures)
    api,
    no_network,
    sessions,
)

HEADER_RULES = [f"WEB-HEADER-00{number}" for number in range(1, 5)]
SQLI = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
XSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
TRANSPORT = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"

# SHA-256 of "<vector> <score> <rating>\n" for all combinations below, produced by
# FIRST's own calculator (first.org/cvss/calculator/cvsscalc31.js, December 2026).
FIRST_RESULTS_SHA256 = "6fa04fcf64443a5156f7e307508256183a58aeccc256c876941b8fb131c74fec"


# --- calculation ------------------------------------------------------------------------


def test_http_transport_vector_scores_4_8():
    """Worked by hand from the specification, without the code under test.

    ISS            = 1 - (1 - 0.22) * (1 - 0.22) * (1 - 0)     = 0.3916
    Impact         = 6.42 * 0.3916                             = 2.514072
    Exploitability = 8.22 * 0.85 * 0.44 * 0.85 * 0.85          = 2.2211673
    Base score     = Roundup(2.514072 + 2.2211673 = 4.7352393) = 4.8
    """
    result = CvssScore(TRANSPORT)
    assert (result.score, result.rating) == (4.8, "Medium")


# Every example of https://www.first.org/cvss/v3.1/examples with a base score
@pytest.mark.parametrize(
    ("cve", "metrics", "score"),
    [
        ("CVE-2013-0375", "AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),
        ("CVE-2014-3566", "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
        ("CVE-2012-1516", "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
        ("CVE-2009-0783", "AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L", 4.2),
        ("CVE-2012-0384", "AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2),
        ("CVE-2015-1098", "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
        ("CVE-2014-0160", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        ("CVE-2014-6271", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVE-2008-1447", "AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:H/A:N", 6.8),
        ("CVE-2014-2005", "AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8),
        ("CVE-2010-0467", "AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N", 5.8),
        ("CVE-2012-1342", "AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N", 5.8),
        ("CVE-2013-6014", "AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:H", 9.3),
        ("CVE-2019-7551", "AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H", 9.0),
        ("CVE-2009-0658", "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
        ("CVE-2011-1265", "AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.8),
        ("CVE-2014-2019", "AV:P/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", 4.6),
        ("CVE-2015-0970", "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8),
        ("CVE-2014-0224", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4),
        ("CVE-2012-5376", "AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H", 9.6),
        ("CVE-2016-1645", "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8),
        ("CVE-2016-2118", "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N", 6.8),
        ("CVE-2017-5942", "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVE-2018-18913", "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
        ("CVE-2016-5558", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L", 8.6),
        ("CVE-2016-5729", "AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 8.2),
        ("CVE-2015-2890", "AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:H", 6.0),
        ("CVE-2018-3652", "AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 7.6),
    ],
)
def test_published_examples(cve, metrics, score):
    result = CvssScore(f"CVSS:3.1/{metrics}")
    assert (result.vector, result.version) == (f"CVSS:3.1/{metrics}", "3.1")
    assert result.score == score, cve


@pytest.mark.parametrize(
    ("metrics", "score", "rating"),
    [
        # Changed scope, limited to 10
        ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "Critical"),
        # No impact, with both scopes
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "None"),
        ("AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N", 0.0, "None"),
    ],
)
def test_limits_of_the_scale(metrics, score, rating):
    result = CvssScore(f"CVSS:3.1/{metrics}")
    assert (result.score, result.rating) == (score, rating)


@pytest.mark.parametrize(
    ("value", "expected"),
    # 0.1 + 0.2 is slightly more than 0.3 and must not become 0.4
    [(4.02, 4.1), (4.0, 4.0), (0.1 + 0.2, 0.3), (10.0, 10.0)],
)
def test_rounding_up(value, expected):
    assert _roundup(value) == expected


def test_every_base_vector_matches_the_official_calculator():
    lines = []
    for values in product("NALP", "LH", "NLH", "NR", "UC", "NLH", "NLH", "NLH"):
        metrics = zip(("AV", "AC", "PR", "UI", "S", "C", "I", "A"), values)
        vector = "CVSS:3.1/" + "/".join(f"{name}:{value}" for name, value in metrics)
        result = CvssScore(vector)
        assert result.vector == vector
        lines.append(f"{vector} {result.score:.1f} {result.rating}\n")
    assert len(set(lines)) == 2592
    assert hashlib.sha256("".join(lines).encode()).hexdigest() == FIRST_RESULTS_SHA256


def test_metrics_are_written_in_the_standard_order():
    result = CvssScore("CVSS:3.1/A:N/I:L/C:L/S:U/UI:N/PR:N/AC:H/AV:N")
    assert (result.vector, result.score) == (TRANSPORT, 4.8)


@pytest.mark.parametrize(
    "vector",
    [
        "",
        SQLI.removeprefix("CVSS:3.1/"),
        SQLI.replace("3.1", "3.0"),
        SQLI.replace("3.1", "4.0"),
        SQLI.removesuffix("/A:H"),
        SQLI + "/A:H",
        SQLI + "/",
        SQLI + "/E:P",
        SQLI + "/X:H",
        SQLI.replace("AV:N", "AV:X"),
        SQLI.replace("AV:N", "AV:"),
        SQLI.replace("AV:N", "AV"),
        SQLI.lower(),
        SQLI + " ",
    ],
)
def test_invalid_vectors_are_refused(vector):
    with pytest.raises(ValueError):
        CvssScore(vector)


def test_a_score_cannot_be_given_by_hand():
    with pytest.raises(TypeError):
        CvssScore(TRANSPORT, score=4.0)


# --- choice for each rule ---------------------------------------------------------------


def test_every_rule_has_a_decision():
    assert set(RULE_CVSS) == {rule.value for rule in RuleId}
    assert all(decision.note for decision in RULE_CVSS.values())


@pytest.mark.parametrize("gap", ["not which data could be read", "whether a login is needed"])
def test_sql_injection_impact_is_not_assumed(gap):
    decision = assess_cvss("WEB-SQLI-001", "confirmed")
    assert decision.score is None
    assert decision.note.startswith(
        "Not scored \u2014 insufficient evidence to determine CVSS impact. "
    )
    assert gap in decision.note


@pytest.mark.parametrize(
    ("rule_id", "vector", "assumption", "evidence"),
    [
        ("WEB-TRANSPORT-001", TRANSPORT, "an attacker on the network path", "uses HTTP"),
        ("WEB-XSS-001", XSS, "that no login is needed", "input becomes part of the page"),
    ],
)
def test_scores_are_marked_as_estimates(rule_id, vector, assumption, evidence):
    decision = assess_cvss(rule_id, "confirmed")
    assert decision.score == CvssScore(vector)
    assert decision.note.startswith(
        "Scenario-based estimate, not verified impact on this target. Assumes "
    )
    assert assumption in decision.note
    assert "The evidence shows only that " in decision.note
    assert evidence in decision.note


def test_no_other_rule_has_a_score():
    scored = {rule for rule, decision in RULE_CVSS.items() if decision.score}
    assert scored == {"WEB-TRANSPORT-001", "WEB-XSS-001"}


@pytest.mark.parametrize("rule_id", HEADER_RULES)
def test_missing_headers_are_not_scored(rule_id):
    decision = assess_cvss(rule_id, "confirmed")
    assert decision.score is None
    assert decision.note.startswith("Not scored \u2014 a missing or weak protective header")


@pytest.mark.parametrize("rule_id", [*RuleId, "UNKNOWN-1"])
@pytest.mark.parametrize(
    ("classification", "reason"),
    [
        ("potential", "only confirmed findings"),
        ("inconclusive", "inconclusive"),
        ("something else", "inconclusive"),
    ],
)
def test_unconfirmed_findings_are_not_scored(rule_id, classification, reason):
    decision = assess_cvss(rule_id, classification)
    assert decision.score is None
    assert decision.note.startswith("Not scored \u2014 ")
    assert reason in decision.note


def test_an_unknown_rule_is_not_scored():
    decision = assess_cvss("UNKNOWN-1", "confirmed")
    assert decision.score is None
    assert decision.note == "Not scored \u2014 no justified CVSS vector is defined for this rule."


@pytest.mark.parametrize("evidence", [None, {}, {"synthetic": True}, {"raw": "x"}])
def test_only_lab_evidence_changes_the_sql_injection_and_xss_reason(evidence):
    simulated = assess_cvss("WEB-SQLI-001", "confirmed", evidence)
    assert simulated is RULE_CVSS["WEB-SQLI-001"]
    lab = assess_cvss("WEB-SQLI-001", "confirmed", {"synthetic": False})
    assert lab.score is None
    assert lab.note.startswith(
        "Not scored \u2014 insufficient evidence to determine CVSS impact. "
    )
    assert "without a login, not which data could be read" in lab.note

    # The lab XSS finding keeps the same vector and score, but its explanatory note
    # describes observed browser execution instead of mere reflection.
    simulated_xss = assess_cvss("WEB-XSS-001", "confirmed", evidence)
    assert simulated_xss is RULE_CVSS["WEB-XSS-001"]
    lab_xss = assess_cvss("WEB-XSS-001", "confirmed", {"synthetic": False})
    assert lab_xss.score is not None
    assert lab_xss.score.vector == RULE_CVSS["WEB-XSS-001"].score.vector
    assert lab_xss.score.score == RULE_CVSS["WEB-XSS-001"].score.score
    assert "observed the injected script execute" in lab_xss.note
    assert "input becomes part of the page" not in lab_xss.note

    # No other rule's note depends on lab evidence.
    for rule_id in RULE_CVSS.keys() - {"WEB-SQLI-001", "WEB-XSS-001"}:
        decision = assess_cvss(rule_id, "confirmed", {"synthetic": False})
        assert decision is RULE_CVSS[rule_id]


# --- stored findings and outputs --------------------------------------------------------


@pytest.fixture
def stored(api, sessions):  # noqa: F811
    """Findings as earlier versions stored them: without any CVSS data."""

    def store(*rows: tuple[str, str]) -> int:
        with sessions() as session:
            target = TargetApplication(name="Old", base_url="https://old.test/")
            session.add(target)
            session.flush()
            assessment = Assessment(
                target_application_id=target.id,
                status="completed",
                outcome="findings_detected",
                started_at=utc_now(),
                completed_at=utc_now(),
            )
            session.add(assessment)
            session.flush()
            for number, (rule_id, status) in enumerate(rows):
                session.add(
                    VulnerabilityFindingRecord(
                        assessment_id=assessment.id,
                        finding_id=f"f-{number}",
                        rule_id=rule_id,
                        target_path="/",
                        affected_component="https://old.test/",
                        status=status,
                        confidence="low",
                        title=f"Finding {number}",
                        category="general",
                        remediation_reference=f"REM-2C/v1/{rule_id}",
                    )
                )
            session.commit()
            return assessment.id

    return store


@pytest.fixture
def scored_rule(monkeypatch):
    """Change the vector of the HTTP rule, as a later version might."""

    def use(vector: str | None) -> None:
        score = CvssScore(vector) if vector else None
        monkeypatch.setitem(RULE_CVSS, "WEB-TRANSPORT-001", RuleCvss(score, "Test note."))

    return use


def outputs(api, assessment_id):  # noqa: F811
    """The findings of one assessment from each output, ordered by ID."""
    base = f"/api/assessments/{assessment_id}/report"
    listed = [
        item
        for item in reversed(api.client.get("/api/findings").json())
        if item["assessment_id"] == assessment_id
    ]
    exported = api.client.get(f"{base}/export?format=json").json()["findings"]
    markdown = api.client.get(f"{base}/export?format=markdown").text
    return listed, api.client.get(base).json()["findings"], exported, markdown


def markdown_sections(markdown: str, count: int) -> list[str]:
    parts = markdown.split("\n### ")
    return [
        next(part for part in parts if part.startswith(f"{number}. Finding"))
        for number in range(1, count + 1)
    ]


def test_all_outputs_agree_for_historical_findings(api, stored):  # noqa: F811
    rows = [(rule.value, "confirmed_observation") for rule in RuleId] + [
        ("WEB-SQLI-001", "suspected_vulnerability"),
        ("WEB-XSS-001", "insufficient_evidence"),
        ("RETIRED-RULE", "confirmed_observation"),
    ]
    listed, reported, exported, markdown = outputs(api, stored(*rows))
    notes = [
        assess_cvss(rule_id, item["classification"]).note
        for (rule_id, _status), item in zip(rows, reported, strict=True)
    ]
    expected = {
        "WEB-TRANSPORT-001": {"score": 4.8, "vector": TRANSPORT},
        "WEB-XSS-001": {"score": 6.1, "vector": XSS},
    }
    scores = [
        {"version": "3.1", "rating": "Medium", **expected[rule_id]}
        if rule_id in expected and status == "confirmed_observation"
        else None
        for rule_id, status in rows
    ]
    for items in (listed, reported, exported):
        assert [item["cvss"] for item in items] == scores
        assert [item["cvss_note"] for item in items] == notes
    sections = markdown_sections(markdown, len(rows))
    for section, score, note in zip(sections, scores, notes, strict=True):
        if score:
            label = "CVSS 3.1 Base Score (scenario-based estimate)"
            assert f"- **{label}**: {score['score']} Medium\n" in section
            assert f"- **CVSS Vector**: `{score['vector']}`\n" in section
            assert f"- **CVSS Note**: {note}\n" in section
        else:
            assert f"- **CVSS 3.1 Base Score**: {note}\n" in section
            assert "CVSS:3.1/" not in section
    assert "0.0" not in markdown


def test_a_reopened_report_follows_the_current_rule(api, stored, scored_rule):  # noqa: F811
    """Documented behaviour: scores are not frozen when a finding is stored."""
    assessment_id = stored(("WEB-TRANSPORT-001", "confirmed_observation"))

    def score():
        (item,) = api.report(assessment_id)["findings"]
        return item["cvss"] and item["cvss"]["score"]

    assert score() == 4.8
    scored_rule(SQLI)
    assert score() == 9.8
    scored_rule(None)
    assert score() is None


@pytest.mark.parametrize("vector", [None, TRANSPORT, SQLI])
def test_cvss_changes_neither_severity_confidence_nor_risk(
    api, stored, scored_rule, vector  # noqa: F811
):
    scored_rule(vector)
    report = api.report(stored(("WEB-TRANSPORT-001", "confirmed_observation")))
    (item,) = report["findings"]
    assert (item["cvss"] is not None) == (vector is not None)
    assert item["severity"] == rule_to_severity(item["rule_id"]).value == "high"
    assert item["confidence"] == "low"
    assert report["summary"]["overall_risk"] == "high"
    assert report["summary"]["severity_counts"] == {
        "critical": 0, "high": 1, "medium": 0, "low": 0, "informational": 0,
    }


def test_reading_scores_writes_nothing(api, sessions, stored):  # noqa: F811
    assessment_id = stored(("WEB-TRANSPORT-001", "confirmed_observation"))
    statements: list[str] = []
    with sessions() as session:
        engine = session.get_bind()
    event.listen(
        engine, "before_cursor_execute", lambda _c, _cur, sql, *_rest: statements.append(sql)
    )
    outputs(api, assessment_id)
    assert statements
    assert all(sql.lstrip().upper().startswith("SELECT") for sql in statements)
    with sessions() as session:
        (record,) = session.scalars(select(VulnerabilityFindingRecord))
        assert not [name for name in record.__table__.columns.keys() if "cvss" in name]


@pytest.mark.parametrize(
    ("host", "score"),
    [("xss-confirmed", 6.1), ("xss-potential", None), ("sqli-confirmed", None)],
)
def test_simulated_findings_keep_their_label(api, host, score):  # noqa: F811
    api.use_runner(simulation_mode=True)
    _, assessment_id = api.create(f"https://{host}.test/page")
    api.start(assessment_id)
    (listed,), (reported,), _, markdown = outputs(api, assessment_id)
    assert listed["execution_mode"] == "simulated"
    assert "SIMULATED ASSESSMENT" in markdown
    assert (reported["cvss"] or {}).get("score") == score
    assert reported["cvss_note"].startswith("Scenario-based estimate" if score else "Not scored")
