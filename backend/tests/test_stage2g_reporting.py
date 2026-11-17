"""Stage 2G reporting and recommendations test suite.

Verifies:
- Severity level and overall risk evaluations.
- Remediation guidance retrieval, caveats, and safety advisories.
- Safe fallback for unregistered remediation references.
- Mandatory risk scoring rules:
  * Failed assessments evaluate to UNKNOWN, never NONE or LOW.
  * Completed assessments with 0 findings evaluate to NONE with accurate disclaimers.
  * Completed assessments with findings evaluate to highest finding severity.
- ReportingService generation from stored database records.
- GET /api/assessments/{id}/report endpoint: 200 OK, 404 Not Found, 409 Conflict on in-progress.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timezone
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session, sessionmaker

from app.database import Base, enable_sqlite_foreign_keys, get_db
from app.main import app
from app.models import (
    Assessment,
    TargetApplication,
    VulnerabilityFindingRecord,
    utc_now,
)
from app.reporting import (
    HUMAN_VERIFICATION_ADVISORY,
    AssessmentInProgressError,
    AssessmentNotFoundError,
    AssessmentReport,
    OverallRiskLevel,
    ReportingService,
    SeverityLevel,
    calculate_overall_risk,
    get_remediation_guidance,
    parse_and_validate_evidence,
    rule_to_severity,
)
from app.reporting.contracts import ReportFinding


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def reporting_db(tmp_path):
    """Isolated SQLite database with foreign keys enabled for reporting tests."""
    db_path = tmp_path / "stage2g_reporting_test.db"
    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    event.listen(engine, "connect", enable_sqlite_foreign_keys)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    try:
        yield engine, session_factory
    finally:
        engine.dispose()


@pytest.fixture
def reporting_client(tmp_path):
    """FastAPI TestClient with isolated temporary database."""
    db_path = tmp_path / "stage2g_api.db"
    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    event.listen(engine, "connect", enable_sqlite_foreign_keys)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def override_get_db() -> Iterator[Session]:
        with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client, session_factory
    app.dependency_overrides.clear()
    engine.dispose()


# ---------------------------------------------------------------------------
# 1. Severity & Remediation Knowledge Base Tests
# ---------------------------------------------------------------------------


def test_standard_rule_severity_mappings():
    """Verify standard rules map to expected severity levels."""
    assert rule_to_severity("WEB-TRANSPORT-001") == SeverityLevel.HIGH
    assert rule_to_severity("WEB-HEADER-002") == SeverityLevel.HIGH
    assert rule_to_severity("WEB-HEADER-004") == SeverityLevel.MEDIUM
    assert rule_to_severity("WEB-HEADER-003") == SeverityLevel.MEDIUM
    assert rule_to_severity("WEB-HEADER-001") == SeverityLevel.LOW
    assert rule_to_severity("NONEXISTENT-RULE") == SeverityLevel.INFORMATIONAL


def test_registered_remediation_guidance_completeness():
    """Verify registered remediation templates provide complete, safe guidance."""
    known_refs = [
        "REM-2C/v1/WEB-TRANSPORT-001",
        "REM-2C/v1/WEB-HEADER-002",
        "REM-2C/v1/WEB-HEADER-004",
        "REM-2C/v1/WEB-HEADER-003",
        "REM-2C/v1/WEB-HEADER-001",
    ]

    for ref in known_refs:
        guidance = get_remediation_guidance(ref)
        assert guidance.reference == ref
        assert bool(guidance.title)
        assert bool(guidance.summary)
        assert bool(guidance.configuration_example)
        assert bool(guidance.verification_steps)
        assert bool(guidance.caveats)
        assert guidance.advisory_notice == HUMAN_VERIFICATION_ADVISORY
        assert guidance.severity in {SeverityLevel.HIGH, SeverityLevel.MEDIUM, SeverityLevel.LOW}


def test_unknown_remediation_reference_fails_safely():
    """Unregistered remediation references fail safely without inventing unverified fixes."""
    guidance = get_remediation_guidance("REM-CUSTOM/v99/UNKNOWN-EXPLOIT", "UNKNOWN-EXPLOIT")
    assert "Manual Security Review Required" in guidance.title
    assert guidance.severity == SeverityLevel.INFORMATIONAL
    assert guidance.priority == 99
    assert "N/A" in guidance.configuration_example or "manual review" in guidance.configuration_example.lower()
    assert guidance.advisory_notice == HUMAN_VERIFICATION_ADVISORY


# ---------------------------------------------------------------------------
# 2. Risk Calculation Engine Tests
# ---------------------------------------------------------------------------


def test_failed_assessment_never_evaluates_to_none_or_low():
    """Failed assessments must evaluate to UNKNOWN, never NONE or LOW."""
    for outcome in ["execution_failed", "execution_timed_out", "insufficient_evidence", "invalid_input"]:
        risk, desc = calculate_overall_risk("failed", outcome, [])
        assert risk == OverallRiskLevel.UNKNOWN
        assert "not complete successfully" in desc or "could not be reliably determined" in desc

    # Even if findings were somehow present, failed status must force UNKNOWN
    mock_finding = ReportFinding(
        id=1,
        finding_id="f1",
        rule_id="WEB-HEADER-001",
        title="Title",
        category="header_security",
        severity=SeverityLevel.LOW,
        confidence="high",
        affected_component="https://target.test/",
        target_path="/",
        status="confirmed_observation",
        evidence=None,
        remediation=get_remediation_guidance("REM-2C/v1/WEB-HEADER-001"),
    )
    risk, _ = calculate_overall_risk("failed", "execution_failed", [mock_finding])
    assert risk == OverallRiskLevel.UNKNOWN


def test_completed_assessment_with_zero_findings_evaluates_to_none_with_disclaimer():
    """Completed assessment with zero findings evaluates to NONE with non-misleading disclaimer."""
    risk, desc = calculate_overall_risk("completed", "analysis_complete", [])
    assert risk == OverallRiskLevel.NONE
    assert "No vulnerability findings were detected" in desc
    assert "does not claim or guarantee the target is completely secure" in desc


def test_completed_assessment_evaluates_to_highest_finding_severity():
    """Completed assessment evaluates to the highest severity among present findings."""
    def _make_finding(rule_id: str, severity: SeverityLevel) -> ReportFinding:
        return ReportFinding(
            id=1,
            finding_id=f"f-{rule_id}",
            rule_id=rule_id,
            title=f"Finding {rule_id}",
            category="header_security",
            severity=severity,
            confidence="high",
            affected_component="https://target.test/",
            target_path="/",
            status="confirmed_observation",
            evidence=None,
            remediation=get_remediation_guidance(None, rule_id),
        )

    low_f = _make_finding("WEB-HEADER-001", SeverityLevel.LOW)
    med_f = _make_finding("WEB-HEADER-003", SeverityLevel.MEDIUM)
    high_f = _make_finding("WEB-HEADER-002", SeverityLevel.HIGH)

    risk_low, _ = calculate_overall_risk("completed", "findings_detected", [low_f])
    assert risk_low == OverallRiskLevel.LOW

    risk_med, _ = calculate_overall_risk("completed", "findings_detected", [low_f, med_f])
    assert risk_med == OverallRiskLevel.MEDIUM

    risk_high, _ = calculate_overall_risk("completed", "findings_detected", [low_f, med_f, high_f])
    assert risk_high == OverallRiskLevel.HIGH


# ---------------------------------------------------------------------------
# 3. ReportingService Integration Tests
# ---------------------------------------------------------------------------


def test_reporting_service_raises_404_for_missing_assessment(reporting_db):
    """ReportingService raises AssessmentNotFoundError when assessment does not exist."""
    _, session_factory = reporting_db
    with session_factory() as session:
        service = ReportingService(session)
        with pytest.raises(AssessmentNotFoundError):
            service.generate_report(99999)


def test_reporting_service_raises_conflict_for_in_progress_assessments(reporting_db):
    """ReportingService raises AssessmentInProgressError for pending or running assessments."""
    _, session_factory = reporting_db
    with session_factory() as session:
        target = TargetApplication(name="Target", base_url="https://test.target/app")
        session.add(target)
        session.commit()

        pending_a = Assessment(target_application_id=target.id, status="pending")
        running_a = Assessment(target_application_id=target.id, status="running")
        session.add_all([pending_a, running_a])
        session.commit()
        p_id, r_id = pending_a.id, running_a.id

    with session_factory() as session:
        service = ReportingService(session)
        with pytest.raises(AssessmentInProgressError):
            service.generate_report(p_id)
        with pytest.raises(AssessmentInProgressError):
            service.generate_report(r_id)


def test_reporting_service_generates_complete_report_with_findings(reporting_db):
    """Generates enriched report with accurate summary, recommendations, and counts."""
    _, session_factory = reporting_db
    with session_factory() as session:
        target = TargetApplication(name="Banking Portal", base_url="https://bank.test/app")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="findings_detected",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()

        f1 = VulnerabilityFindingRecord(
            assessment_id=assessment.id,
            finding_id="f1-uuid",
            rule_id="WEB-HEADER-002",
            target_path="/app",
            affected_component="https://bank.test/app",
            status="confirmed_observation",
            confidence="high",
            title="Missing Content-Security-Policy",
            category="header_security",
            remediation_reference="REM-2C/v1/WEB-HEADER-002",
            evidence=json.dumps({"status": "missing_header", "header_name": "content-security-policy"}),
            created_at=utc_now(),
        )
        f2 = VulnerabilityFindingRecord(
            assessment_id=assessment.id,
            finding_id="f2-uuid",
            rule_id="WEB-HEADER-001",
            target_path="/app",
            affected_component="https://bank.test/app",
            status="confirmed_observation",
            confidence="high",
            title="Missing X-Content-Type-Options",
            category="header_security",
            remediation_reference="REM-2C/v1/WEB-HEADER-001",
            evidence=json.dumps({"status": "missing_header", "header_name": "x-content-type-options"}),
            created_at=utc_now(),
        )
        session.add_all([f1, f2])
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)

        assert isinstance(report, AssessmentReport)
        assert report.assessment_id == a_id
        assert report.target_name == "Banking Portal"
        assert report.target_base_url == "https://bank.test/app"
        assert report.status == "completed"
        assert report.outcome == "findings_detected"
        assert report.summary.overall_risk == OverallRiskLevel.HIGH
        assert report.summary.total_findings == 2
        assert report.summary.severity_counts["high"] == 1
        assert report.summary.severity_counts["low"] == 1
        assert report.summary.severity_counts["critical"] == 0
        assert report.summary.category_counts["header_security"] == 2
        assert len(report.findings) == 2
        assert len(report.recommendations) == 2
        # Recommendations sorted by priority
        assert report.recommendations[0].priority < report.recommendations[1].priority
        assert report.advisory_notice == HUMAN_VERIFICATION_ADVISORY


def test_reporting_service_generates_report_for_zero_findings(reporting_db):
    """Generates valid report with overall_risk='none' when zero findings exist."""
    _, session_factory = reporting_db
    with session_factory() as session:
        target = TargetApplication(name="Hardened Site", base_url="https://secure.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="analysis_complete",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)

        assert report.summary.overall_risk == OverallRiskLevel.NONE
        assert report.summary.total_findings == 0
        assert len(report.findings) == 0
        assert len(report.recommendations) == 0


def test_reporting_service_generates_report_for_failed_assessment(reporting_db):
    """Generates valid report with overall_risk='unknown' when assessment failed."""
    _, session_factory = reporting_db
    with session_factory() as session:
        target = TargetApplication(name="Failed Scan Target", base_url="https://failed.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="failed",
            outcome="execution_failed",
            error_code="authorization_denied",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)

        assert report.status == "failed"
        assert report.outcome == "execution_failed"
        assert report.error_code == "authorization_denied"
        assert report.summary.overall_risk == OverallRiskLevel.UNKNOWN
        assert report.summary.total_findings == 0


# ---------------------------------------------------------------------------
# 4. REST API Endpoint Tests (GET /api/assessments/{id}/report)
# ---------------------------------------------------------------------------


def test_api_get_report_returns_200_for_completed_assessment(reporting_client):
    """GET /api/assessments/{id}/report returns 200 with structured report payload."""
    client, session_factory = reporting_client

    with session_factory() as session:
        target = TargetApplication(name="E-Commerce API", base_url="https://shop.test/api")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="findings_detected",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()

        f = VulnerabilityFindingRecord(
            assessment_id=assessment.id,
            finding_id="f-shop-001",
            rule_id="WEB-HEADER-004",
            target_path="/api",
            affected_component="https://shop.test/api",
            status="confirmed_observation",
            confidence="high",
            title="Missing Framing Protection",
            category="header_security",
            remediation_reference="REM-2C/v1/WEB-HEADER-004",
            evidence=json.dumps({"status": "missing_header"}),
            created_at=utc_now(),
        )
        session.add(f)
        session.commit()
        a_id = assessment.id

    res = client.get(f"/api/assessments/{a_id}/report")
    assert res.status_code == 200
    data = res.json()

    assert data["assessment_id"] == a_id
    assert data["target_name"] == "E-Commerce API"
    assert data["target_base_url"] == "https://shop.test/api"
    assert data["status"] == "completed"
    assert data["outcome"] == "findings_detected"
    assert data["summary"]["overall_risk"] == "medium"
    assert data["summary"]["total_findings"] == 1
    assert data["summary"]["severity_counts"]["medium"] == 1
    assert len(data["findings"]) == 1
    assert data["findings"][0]["severity"] == "medium"
    assert data["findings"][0]["confidence"] == "high"
    assert data["findings"][0]["remediation"]["reference"] == "REM-2C/v1/WEB-HEADER-004"
    assert len(data["recommendations"]) == 1
    assert data["recommendations"][0]["reference"] == "REM-2C/v1/WEB-HEADER-004"
    assert data["advisory_notice"] == HUMAN_VERIFICATION_ADVISORY


def test_api_get_report_returns_404_for_missing_assessment(reporting_client):
    """GET /api/assessments/99999/report returns 404."""
    client, _ = reporting_client
    res = client.get("/api/assessments/99999/report")
    assert res.status_code == 404
    assert res.json()["detail"] == "Assessment not found"


def test_api_get_report_returns_409_for_pending_or_running_assessment(reporting_client):
    """GET /api/assessments/{id}/report returns 409 Conflict when assessment is pending or running."""
    client, session_factory = reporting_client

    with session_factory() as session:
        target = TargetApplication(name="Target", base_url="https://test.test/")
        session.add(target)
        session.commit()

        p_assessment = Assessment(target_application_id=target.id, status="pending")
        r_assessment = Assessment(target_application_id=target.id, status="running")
        session.add_all([p_assessment, r_assessment])
        session.commit()
        p_id, r_id = p_assessment.id, r_assessment.id

    res_p = client.get(f"/api/assessments/{p_id}/report")
    assert res_p.status_code == 409
    assert "in progress" in res_p.json()["detail"].lower()

    res_r = client.get(f"/api/assessments/{r_id}/report")
    assert res_r.status_code == 409
    assert "in progress" in res_r.json()["detail"].lower()


# ---------------------------------------------------------------------------
# 5. Targeted Correction Tests (Stage 2G Review Items)
# ---------------------------------------------------------------------------


def test_unexpected_status_and_outcomes_evaluate_to_unknown():
    """Any non-completed status or unrecognized outcome evaluates to UNKNOWN."""
    mock_finding = ReportFinding(
        id=1,
        finding_id="f1",
        rule_id="WEB-HEADER-001",
        title="Title",
        category="header_security",
        severity=SeverityLevel.LOW,
        confidence="high",
        affected_component="https://target.test/",
        target_path="/",
        status="confirmed_observation",
        evidence=None,
        remediation=get_remediation_guidance("REM-2C/v1/WEB-HEADER-001"),
    )
    for st in ["pending", "running", "cancelled", "unknown", "", None]:
        risk, desc = calculate_overall_risk(st, "findings_detected", [mock_finding])
        assert risk == OverallRiskLevel.UNKNOWN
        assert "could not be reliably determined" in desc

    for out in ["corrupted", "aborted", "partial_run", "unknown_outcome", "", None]:
        risk, desc = calculate_overall_risk("completed", out, [mock_finding])
        assert risk == OverallRiskLevel.UNKNOWN
        assert "could not be reliably determined" in desc


def test_parse_and_validate_evidence_shapes():
    """Verify parse_and_validate_evidence safely handles dicts, arrays, primitives, null, and malformed strings."""
    # 1. Dict
    assert parse_and_validate_evidence('{"status": "ok", "count": 5}') == {"status": "ok", "count": 5}

    # 2. Array/List -> wrapped in {"raw": [...]}
    assert parse_and_validate_evidence('["item1", "item2"]') == {"raw": ["item1", "item2"]}

    # 3. String primitive -> wrapped in {"raw": ...}
    assert parse_and_validate_evidence('"test_string"') == {"raw": "test_string"}

    # 4. Number primitive -> wrapped in {"raw": ...}
    assert parse_and_validate_evidence('42') == {"raw": 42}

    # 5. Boolean primitive -> wrapped in {"raw": ...}
    assert parse_and_validate_evidence('true') == {"raw": True}

    # 6. Null / empty string / whitespace -> None
    assert parse_and_validate_evidence(None) is None
    assert parse_and_validate_evidence("") is None
    assert parse_and_validate_evidence("   ") is None
    assert parse_and_validate_evidence("null") is None

    # 7. Malformed JSON -> safely wrapped in {"raw": ...} without throwing
    malformed = "{malformed: invalid_json"
    assert parse_and_validate_evidence(malformed) == {"raw": malformed}


def test_mismatched_remediation_reference_fails_safely_to_informational():
    """Mismatched remediation reference and rule_id fails safely to INFORMATIONAL with mismatch note."""
    # Rule is WEB-HEADER-001, but reference is for WEB-TRANSPORT-001
    guidance = get_remediation_guidance(
        remediation_reference="REM-2C/v1/WEB-TRANSPORT-001",
        rule_id="WEB-HEADER-001",
    )
    assert guidance.severity == SeverityLevel.INFORMATIONAL
    assert "mismatch" in guidance.title.lower()
    assert "does not match finding rule" in guidance.summary.lower()
    assert "mapping before remediation" in guidance.verification_steps.lower()

    # Unknown reference
    unknown = get_remediation_guidance("REM-UNKNOWN-9999", "WEB-CUSTOM-001")
    assert unknown.severity == SeverityLevel.INFORMATIONAL
    assert "manual security review required" in unknown.title.lower()


def test_rapid_report_generation_produces_unique_report_ids(reporting_db):
    """Multiple report generation calls in rapid succession produce distinct unique report_ids."""
    _, session_factory = reporting_db
    with session_factory() as session:
        target = TargetApplication(name="Target App", base_url="https://app.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="analysis_complete",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report_ids = [service.generate_report(a_id).report_id for _ in range(20)]
        assert len(report_ids) == len(set(report_ids)), "All generated report IDs must be strictly unique"


def test_finding_retains_severity_when_remediation_reference_is_mismatched_or_invalid(reporting_db):
    """A finding must retain its canonical severity (e.g. HIGH for WEB-TRANSPORT-001)

    even when its remediation reference is mismatched (pointing to another rule)
    or completely unknown. Invalid remediation metadata must NEVER downgrade finding severity.
    """
    _, session_factory = reporting_db
    with session_factory() as session:
        target = TargetApplication(name="Banking API", base_url="https://bank.test/api")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="findings_detected",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()

        # Finding 1: WEB-TRANSPORT-001 (canonical HIGH) with mismatched reference (REM-2C/v1/WEB-HEADER-001)
        f_mismatched = VulnerabilityFindingRecord(
            assessment_id=assessment.id,
            finding_id="f-transport-mismatch",
            rule_id="WEB-TRANSPORT-001",
            target_path="/api",
            affected_component="https://bank.test/api",
            status="confirmed_observation",
            confidence="high",
            title="Transport Layer Security Missing HSTS",
            category="transport_security",
            remediation_reference="REM-2C/v1/WEB-HEADER-001",  # Mismatched reference from low-severity header rule
            evidence=json.dumps({"status": "no_hsts"}),
            created_at=utc_now(),
        )

        # Finding 2: WEB-HEADER-002 (canonical HIGH) with completely unknown reference
        f_unknown = VulnerabilityFindingRecord(
            assessment_id=assessment.id,
            finding_id="f-csp-unknown",
            rule_id="WEB-HEADER-002",
            target_path="/api",
            affected_component="https://bank.test/api",
            status="confirmed_observation",
            confidence="high",
            title="Missing CSP Policy",
            category="header_security",
            remediation_reference="REM-INVALID-9999",  # Completely invalid/unknown reference
            evidence=json.dumps({"status": "no_csp"}),
            created_at=utc_now(),
        )
        session.add_all([f_mismatched, f_unknown])
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)

        # 1. Finding 1 retains HIGH severity
        finding1 = next(f for f in report.findings if f.rule_id == "WEB-TRANSPORT-001")
        assert finding1.severity == SeverityLevel.HIGH, "Finding severity must remain HIGH despite mismatched reference"
        # Remediation guidance is safely rejected with clear review notice and unavailable config
        assert finding1.remediation.reference == "REM-2C/v1/WEB-HEADER-001"
        assert "mismatch" in finding1.remediation.title.lower()
        assert "withheld" in finding1.remediation.summary.lower()
        assert "unavailable" in finding1.remediation.configuration_example.lower()

        # 2. Finding 2 retains HIGH severity
        finding2 = next(f for f in report.findings if f.rule_id == "WEB-HEADER-002")
        assert finding2.severity == SeverityLevel.HIGH, "Finding severity must remain HIGH despite unknown reference"
        assert "unavailable" in finding2.remediation.configuration_example.lower() or "requires manual review" in finding2.remediation.configuration_example.lower()

        # 3. Overall risk and severity counts reflect HIGH severity, never downgraded to INFORMATIONAL or LOW
        assert report.summary.overall_risk == OverallRiskLevel.HIGH
        assert report.summary.severity_counts["high"] == 2
        assert report.summary.severity_counts["informational"] == 0


