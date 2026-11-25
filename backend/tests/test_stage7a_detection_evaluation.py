"""Stage 7A: Comprehensive Offline Vulnerability Detection Evaluation & Fixtures.

This module implements the 30-case deterministic fixture evaluation matrix
across all five implemented detection rules:
- WEB-TRANSPORT-001 (Cleartext HTTP vs HTTPS)
- WEB-HEADER-001 (X-Content-Type-Options: nosniff)
- WEB-HEADER-002 (Content-Security-Policy: Enforced vs Report-Only / Malformed)
- WEB-HEADER-003 (Strict-Transport-Security: HTTPS-only, max-age, duplicate/conflicting handling)
- WEB-HEADER-004 (Framing Protection: CSP frame-ancestors & X-Frame-Options)

All tests are strictly offline, deterministic, and self-contained.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

import pytest

from app.execution.contracts import ExecutionStatus
from app.reconnaissance.contracts import ReconnaissanceResult
from app.reporting.contracts import SeverityLevel
from app.reporting.service import rule_to_severity
from app.vulnerability_detection import (
    DEFAULT_RULES,
    FindingConfidence,
    FindingStatus,
    RuleId,
    VulnerabilityDetector,
    VulnerabilityEvidence,
    VulnerabilityFinding,
    WebHeader001Rule,
    WebHeader002Rule,
    WebHeader003Rule,
    WebHeader004Rule,
    WebTransport001Rule,
    compute_finding_id,
)


@dataclass(frozen=True, slots=True)
class DetectionFixture:
    """Deterministic fixture contract for offline detection rule evaluation."""

    fixture_id: str
    rule_id: str
    scenario_description: str
    evidence: VulnerabilityEvidence
    expected_status: FindingStatus | None  # None indicates compliant / no finding produced
    expected_confidence: FindingConfidence | None
    expected_title: str | None
    expected_evidence_subset: dict[str, Any] | None


# ---------------------------------------------------------------------------
# 30-Case Deterministic Detection Fixture Matrix
# ---------------------------------------------------------------------------

EVALUATION_FIXTURES: tuple[DetectionFixture, ...] = (
    # --- WEB-TRANSPORT-001: Cleartext Transport (HTTP vs HTTPS) ---
    DetectionFixture(
        fixture_id="FIX-TRANS-POS-1",
        rule_id="WEB-TRANSPORT-001",
        scenario_description="Cleartext HTTP scheme on standard port",
        evidence=VulnerabilityEvidence(
            target_scheme="http",
            target_hostname="target.example.test",
            target_port=80,
            tls_established=None,
        ),
        expected_status=FindingStatus.CONFIRMED_OBSERVATION,
        expected_confidence=FindingConfidence.HIGH,
        expected_title="Insecure Cleartext Transport (HTTP)",
        expected_evidence_subset={"target_scheme": "http", "target_hostname": "target.example.test"},
    ),
    DetectionFixture(
        fixture_id="FIX-TRANS-NEG-1",
        rule_id="WEB-TRANSPORT-001",
        scenario_description="Valid HTTPS scheme on standard port",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            target_port=443,
            tls_established=True,
        ),
        expected_status=None,
        expected_confidence=None,
        expected_title=None,
        expected_evidence_subset=None,
    ),
    DetectionFixture(
        fixture_id="FIX-TRANS-BND-1",
        rule_id="WEB-TRANSPORT-001",
        scenario_description="Valid HTTPS scheme on non-standard port",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            target_port=8443,
            tls_established=True,
        ),
        expected_status=None,
        expected_confidence=None,
        expected_title=None,
        expected_evidence_subset=None,
    ),
    DetectionFixture(
        fixture_id="FIX-TRANS-ERR-1",
        rule_id="WEB-TRANSPORT-001",
        scenario_description="Contradictory transport: HTTP scheme with TLS standard port 443",
        evidence=VulnerabilityEvidence(
            target_scheme="http",
            target_hostname="target.example.test",
            target_port=443,
            tls_established=None,
        ),
        expected_status=FindingStatus.INSUFFICIENT_EVIDENCE,
        expected_confidence=FindingConfidence.LOW,
        expected_title="Insufficient Evidence for Transport Security (Contradictory Scheme/Transport)",
        expected_evidence_subset={"reason": "contradictory_transport_evidence"},
    ),
    DetectionFixture(
        fixture_id="FIX-TRANS-ERR-2",
        rule_id="WEB-TRANSPORT-001",
        scenario_description="Contradictory transport: HTTPS scheme with tls_established=False",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            target_port=443,
            tls_established=False,
        ),
        expected_status=FindingStatus.INSUFFICIENT_EVIDENCE,
        expected_confidence=FindingConfidence.LOW,
        expected_title="Insufficient Evidence for Transport Security (Contradictory Scheme/Transport)",
        expected_evidence_subset={"reason": "contradictory_transport_evidence"},
    ),

    # --- WEB-HEADER-001: X-Content-Type-Options (nosniff) ---
    DetectionFixture(
        fixture_id="FIX-XCTO-POS-1",
        rule_id="WEB-HEADER-001",
        scenario_description="Missing X-Content-Type-Options response header",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"server": "nginx"},
        ),
        expected_status=FindingStatus.CONFIRMED_OBSERVATION,
        expected_confidence=FindingConfidence.HIGH,
        expected_title="Missing X-Content-Type-Options Header",
        expected_evidence_subset={"header_name": "x-content-type-options", "status": "missing"},
    ),
    DetectionFixture(
        fixture_id="FIX-XCTO-POS-2",
        rule_id="WEB-HEADER-001",
        scenario_description="Empty or whitespace-only X-Content-Type-Options header",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"x-content-type-options": "   "},
        ),
        expected_status=FindingStatus.CONFIRMED_OBSERVATION,
        expected_confidence=FindingConfidence.HIGH,
        expected_title="Missing X-Content-Type-Options Header",
        expected_evidence_subset={"header_name": "x-content-type-options", "status": "missing"},
    ),
    DetectionFixture(
        fixture_id="FIX-XCTO-POS-3",
        rule_id="WEB-HEADER-001",
        scenario_description="Invalid or ineffective X-Content-Type-Options directive",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"x-content-type-options": "sniff"},
        ),
        expected_status=FindingStatus.CONFIRMED_OBSERVATION,
        expected_confidence=FindingConfidence.HIGH,
        expected_title="Invalid or Ineffective X-Content-Type-Options Header",
        expected_evidence_subset={"header_name": "x-content-type-options", "status": "invalid_directive"},
    ),
    DetectionFixture(
        fixture_id="FIX-XCTO-NEG-1",
        rule_id="WEB-HEADER-001",
        scenario_description="Valid lowercase nosniff directive",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"x-content-type-options": "nosniff"},
        ),
        expected_status=None,
        expected_confidence=None,
        expected_title=None,
        expected_evidence_subset=None,
    ),
    DetectionFixture(
        fixture_id="FIX-XCTO-NEG-2",
        rule_id="WEB-HEADER-001",
        scenario_description="Case-insensitive and whitespace-padded nosniff directive",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"x-content-type-options": "  NoSniff  "},
        ),
        expected_status=None,
        expected_confidence=None,
        expected_title=None,
        expected_evidence_subset=None,
    ),
    DetectionFixture(
        fixture_id="FIX-XCTO-MIS-1",
        rule_id="WEB-HEADER-001",
        scenario_description="Headers unavailable (headers=None)",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers=None,
        ),
        expected_status=FindingStatus.INSUFFICIENT_EVIDENCE,
        expected_confidence=FindingConfidence.LOW,
        expected_title="Insufficient Evidence for X-Content-Type-Options",
        expected_evidence_subset={"reason": "headers_unavailable"},
    ),

    # --- WEB-HEADER-002: Content-Security-Policy (CSP) ---
    DetectionFixture(
        fixture_id="FIX-CSP-POS-1",
        rule_id="WEB-HEADER-002",
        scenario_description="Missing Content-Security-Policy header entirely",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"server": "apache"},
        ),
        expected_status=FindingStatus.CONFIRMED_OBSERVATION,
        expected_confidence=FindingConfidence.HIGH,
        expected_title="Missing Enforced Content-Security-Policy Header",
        expected_evidence_subset={"header_name": "content-security-policy", "status": "missing_enforced", "report_only_present": False},
    ),
    DetectionFixture(
        fixture_id="FIX-CSP-POS-2",
        rule_id="WEB-HEADER-002",
        scenario_description="Report-Only CSP present without enforced CSP header",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"content-security-policy-report-only": "default-src 'self'"},
        ),
        expected_status=FindingStatus.CONFIRMED_OBSERVATION,
        expected_confidence=FindingConfidence.HIGH,
        expected_title="Missing Enforced Content-Security-Policy Header",
        expected_evidence_subset={"header_name": "content-security-policy", "status": "missing_enforced", "report_only_present": True},
    ),
    DetectionFixture(
        fixture_id="FIX-CSP-POS-3",
        rule_id="WEB-HEADER-002",
        scenario_description="Malformed or unrecognized CSP directives",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"content-security-policy": "foo bar none 123"},
        ),
        expected_status=FindingStatus.CONFIRMED_OBSERVATION,
        expected_confidence=FindingConfidence.HIGH,
        expected_title="Malformed or Ineffective Content-Security-Policy Header",
        expected_evidence_subset={"header_name": "content-security-policy", "status": "malformed_or_invalid"},
    ),
    DetectionFixture(
        fixture_id="FIX-CSP-NEG-1",
        rule_id="WEB-HEADER-002",
        scenario_description="Valid enforced CSP with default-src directive",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"content-security-policy": "default-src 'self'"},
        ),
        expected_status=None,
        expected_confidence=None,
        expected_title=None,
        expected_evidence_subset=None,
    ),
    DetectionFixture(
        fixture_id="FIX-CSP-NEG-2",
        rule_id="WEB-HEADER-002",
        scenario_description="Valid multi-directive enforced CSP policy",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"content-security-policy": "default-src 'self'; script-src 'self'; base-uri 'none'"},
        ),
        expected_status=None,
        expected_confidence=None,
        expected_title=None,
        expected_evidence_subset=None,
    ),
    DetectionFixture(
        fixture_id="FIX-CSP-MIS-1",
        rule_id="WEB-HEADER-002",
        scenario_description="Headers unavailable (headers=None)",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers=None,
        ),
        expected_status=FindingStatus.INSUFFICIENT_EVIDENCE,
        expected_confidence=FindingConfidence.LOW,
        expected_title="Insufficient Evidence for Content-Security-Policy",
        expected_evidence_subset={"reason": "headers_unavailable"},
    ),

    # --- WEB-HEADER-003: Strict-Transport-Security (HSTS) ---
    DetectionFixture(
        fixture_id="FIX-HSTS-POS-1",
        rule_id="WEB-HEADER-003",
        scenario_description="Missing Strict-Transport-Security header on HTTPS target",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"content-type": "text/html"},
        ),
        expected_status=FindingStatus.CONFIRMED_OBSERVATION,
        expected_confidence=FindingConfidence.HIGH,
        expected_title="Missing Strict-Transport-Security Header",
        expected_evidence_subset={"header_name": "strict-transport-security", "status": "missing"},
    ),
    DetectionFixture(
        fixture_id="FIX-HSTS-POS-2",
        rule_id="WEB-HEADER-003",
        scenario_description="HSTS header present but lacks required max-age directive",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"strict-transport-security": "includeSubDomains; preload"},
        ),
        expected_status=FindingStatus.CONFIRMED_OBSERVATION,
        expected_confidence=FindingConfidence.HIGH,
        expected_title="Missing Strict-Transport-Security Header (Missing max-age)",
        expected_evidence_subset={"header_name": "strict-transport-security", "status": "missing_max_age"},
    ),
    DetectionFixture(
        fixture_id="FIX-HSTS-POS-3",
        rule_id="WEB-HEADER-003",
        scenario_description="HSTS max-age directive is zero (ineffective)",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"strict-transport-security": "max-age=0"},
        ),
        expected_status=FindingStatus.CONFIRMED_OBSERVATION,
        expected_confidence=FindingConfidence.HIGH,
        expected_title="Missing or Ineffective Strict-Transport-Security Header (max-age is 0)",
        expected_evidence_subset={"header_name": "strict-transport-security", "status": "max_age_zero"},
    ),
    DetectionFixture(
        fixture_id="FIX-HSTS-NEG-1",
        rule_id="WEB-HEADER-003",
        scenario_description="Valid HSTS header with non-zero max-age on HTTPS target",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"strict-transport-security": "max-age=31536000; includeSubDomains"},
        ),
        expected_status=None,
        expected_confidence=None,
        expected_title=None,
        expected_evidence_subset=None,
    ),
    DetectionFixture(
        fixture_id="FIX-HSTS-NEG-2",
        rule_id="WEB-HEADER-003",
        scenario_description="HTTP target: HSTS is inapplicable and MUST NOT produce a missing HSTS finding",
        evidence=VulnerabilityEvidence(
            target_scheme="http",
            target_hostname="target.example.test",
            target_port=80,
            headers={"content-type": "text/html"},
        ),
        expected_status=None,
        expected_confidence=None,
        expected_title=None,
        expected_evidence_subset=None,
    ),
    DetectionFixture(
        fixture_id="FIX-HSTS-ERR-1",
        rule_id="WEB-HEADER-003",
        scenario_description="Duplicate conflicting max-age directives (ambiguous/conflicting)",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"strict-transport-security": "max-age=0, max-age=31536000"},
        ),
        expected_status=FindingStatus.INSUFFICIENT_EVIDENCE,
        expected_confidence=FindingConfidence.LOW,
        expected_title="Insufficient Evidence for Strict-Transport-Security (Conflicting or Duplicate Directives)",
        expected_evidence_subset={"header_name": "strict-transport-security", "status": "conflicting_duplicate_headers"},
    ),
    DetectionFixture(
        fixture_id="FIX-HSTS-MIS-1",
        rule_id="WEB-HEADER-003",
        scenario_description="Headers unavailable on HTTPS target (headers=None)",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers=None,
        ),
        expected_status=FindingStatus.INSUFFICIENT_EVIDENCE,
        expected_confidence=FindingConfidence.LOW,
        expected_title="Insufficient Evidence for Strict-Transport-Security",
        expected_evidence_subset={"reason": "headers_unavailable"},
    ),

    # --- WEB-HEADER-004: Framing Protection (CSP frame-ancestors & X-Frame-Options) ---
    DetectionFixture(
        fixture_id="FIX-FRAME-POS-1",
        rule_id="WEB-HEADER-004",
        scenario_description="Missing framing protection: neither CSP frame-ancestors nor X-Frame-Options",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"server": "nginx"},
        ),
        expected_status=FindingStatus.CONFIRMED_OBSERVATION,
        expected_confidence=FindingConfidence.HIGH,
        expected_title="Missing Framing Protection (CSP frame-ancestors or X-Frame-Options)",
        expected_evidence_subset={"header_name": "x-frame-options", "status": "missing_framing_protection"},
    ),
    DetectionFixture(
        fixture_id="FIX-FRAME-NEG-1",
        rule_id="WEB-HEADER-004",
        scenario_description="Compliant framing protection via X-Frame-Options: DENY",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"x-frame-options": "DENY"},
        ),
        expected_status=None,
        expected_confidence=None,
        expected_title=None,
        expected_evidence_subset=None,
    ),
    DetectionFixture(
        fixture_id="FIX-FRAME-NEG-2",
        rule_id="WEB-HEADER-004",
        scenario_description="Compliant framing protection via X-Frame-Options: SAMEORIGIN",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"x-frame-options": "sameorigin"},
        ),
        expected_status=None,
        expected_confidence=None,
        expected_title=None,
        expected_evidence_subset=None,
    ),
    DetectionFixture(
        fixture_id="FIX-FRAME-NEG-3",
        rule_id="WEB-HEADER-004",
        scenario_description="Compliant framing protection via CSP frame-ancestors directive",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"content-security-policy": "frame-ancestors 'none'"},
        ),
        expected_status=None,
        expected_confidence=None,
        expected_title=None,
        expected_evidence_subset=None,
    ),
    DetectionFixture(
        fixture_id="FIX-FRAME-POS-2",
        rule_id="WEB-HEADER-004",
        scenario_description="Invalid XFO directive (ALLOW-FROM) without CSP frame-ancestors",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers={"x-frame-options": "ALLOW-FROM https://partner.example.com"},
        ),
        expected_status=FindingStatus.CONFIRMED_OBSERVATION,
        expected_confidence=FindingConfidence.HIGH,
        expected_title="Missing Framing Protection (CSP frame-ancestors or X-Frame-Options)",
        expected_evidence_subset={"header_name": "x-frame-options", "status": "missing_framing_protection"},
    ),
    DetectionFixture(
        fixture_id="FIX-FRAME-MIS-1",
        rule_id="WEB-HEADER-004",
        scenario_description="Headers unavailable (headers=None)",
        evidence=VulnerabilityEvidence(
            target_scheme="https",
            target_hostname="target.example.test",
            headers=None,
        ),
        expected_status=FindingStatus.INSUFFICIENT_EVIDENCE,
        expected_confidence=FindingConfidence.LOW,
        expected_title="Insufficient Evidence for Framing Protection",
        expected_evidence_subset={"reason": "headers_unavailable"},
    ),
)


_RULES_BY_ID = {
    "WEB-TRANSPORT-001": WebTransport001Rule(),
    "WEB-HEADER-001": WebHeader001Rule(),
    "WEB-HEADER-002": WebHeader002Rule(),
    "WEB-HEADER-003": WebHeader003Rule(),
    "WEB-HEADER-004": WebHeader004Rule(),
}


# ---------------------------------------------------------------------------
# Parameterized Fixture Evaluation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("fixture", EVALUATION_FIXTURES, ids=lambda f: f.fixture_id)
def test_deterministic_detection_fixture_evaluation(fixture: DetectionFixture) -> None:
    """Evaluate each of the 30 deterministic fixtures against its target rule."""
    rule = _RULES_BY_ID[fixture.rule_id]
    finding = rule.evaluate(fixture.evidence)

    if fixture.expected_status is None:
        assert finding is None, (
            f"Expected rule {fixture.rule_id} to produce no finding for {fixture.fixture_id}, "
            f"but got: {finding}"
        )
    else:
        assert finding is not None, (
            f"Expected rule {fixture.rule_id} to produce finding for {fixture.fixture_id}, "
            f"but got None"
        )
        assert finding.rule_id == fixture.rule_id
        assert finding.status == fixture.expected_status
        assert finding.confidence == fixture.expected_confidence
        assert finding.title == fixture.expected_title

        if fixture.expected_evidence_subset is not None:
            for k, expected_v in fixture.expected_evidence_subset.items():
                assert k in finding.evidence, f"Expected key '{k}' in finding evidence for {fixture.fixture_id}"
                assert finding.evidence[k] == expected_v, (
                    f"Evidence key '{k}' mismatch for {fixture.fixture_id}: "
                    f"expected {expected_v}, got {finding.evidence[k]}"
                )


# ---------------------------------------------------------------------------
# Independent Verification of Finding Severity vs. Finding Confidence
# ---------------------------------------------------------------------------


def test_finding_confidence_is_strictly_evidence_reliability_not_severity() -> None:
    """Prove that finding confidence represents evidence reliability and never severity."""
    # 1. Allowed confidence values are strictly high, medium, low
    for conf in (FindingConfidence.HIGH, FindingConfidence.MEDIUM, FindingConfidence.LOW):
        f = VulnerabilityFinding(
            rule_id="WEB-TRANSPORT-001",
            affected_component="http://example.test/",
            confidence=conf,
            remediation_reference="REM-2C/v1/WEB-TRANSPORT-001",
        )
        assert f.confidence == conf

    # 2. Rejection of severity and impact terminology
    for forbidden in ("critical", "severe", "severity", "risk", "impact", "info", "informational"):
        with pytest.raises(ValueError, match="evidence reliability"):
            VulnerabilityFinding(
                rule_id="WEB-TRANSPORT-001",
                affected_component="http://example.test/",
                confidence=forbidden,
                remediation_reference="REM-2C/v1/WEB-TRANSPORT-001",
            )


def test_standard_rule_severity_mapping_is_distinct_from_finding_confidence() -> None:
    """Prove that severity is mapped at the reporting layer, independent of finding confidence."""
    # Expected standard severities mapped by reporting layer
    expected_severities = {
        "WEB-TRANSPORT-001": SeverityLevel.HIGH,
        "WEB-HEADER-002": SeverityLevel.HIGH,
        "WEB-HEADER-003": SeverityLevel.MEDIUM,
        "WEB-HEADER-004": SeverityLevel.MEDIUM,
        "WEB-HEADER-001": SeverityLevel.LOW,
    }

    for rule_id, expected_sev in expected_severities.items():
        assert rule_to_severity(rule_id) == expected_sev

    # Unknown rule safely resolves to INFORMATIONAL
    assert rule_to_severity("UNKNOWN-RULE-999") == SeverityLevel.INFORMATIONAL


# ---------------------------------------------------------------------------
# Deterministic Finding Deduplication & Observation Identity
# ---------------------------------------------------------------------------


def test_deterministic_deduplication_across_multiple_evaluations() -> None:
    """Verify that VulnerabilityDetector deduplicates identical findings deterministically."""
    detector = VulnerabilityDetector()

    # Create two identical evidence instances
    ev1 = VulnerabilityEvidence(
        target_scheme="http",
        target_hostname="target.example.test",
        target_port=80,
    )
    ev2 = VulnerabilityEvidence(
        target_scheme="http",
        target_hostname="target.example.test",
        target_port=80,
    )

    # Detecting across both identical items must yield exactly 1 finding per rule
    findings = detector.detect_all([ev1, ev2])
    # HTTP target triggers WEB-TRANSPORT-001 (and header missing findings)
    transport_findings = [f for f in findings if f.rule_id == "WEB-TRANSPORT-001"]
    assert len(transport_findings) == 1
    assert transport_findings[0].status == FindingStatus.CONFIRMED_OBSERVATION


def test_distinct_target_paths_produce_distinct_finding_ids() -> None:
    """Verify that different targets produce distinct deterministic finding UUIDs."""
    id1 = compute_finding_id("1", "WEB-HEADER-001", "https://example.test/path1", "status=missing")
    id2 = compute_finding_id("1", "WEB-HEADER-001", "https://example.test/path2", "status=missing")
    assert id1 != id2


# ---------------------------------------------------------------------------
# Reconnaissance Conversion Limitation Test
# ---------------------------------------------------------------------------


def test_reconnaissance_result_conversion_sets_headers_to_none() -> None:
    """Document and verify that conversion from ReconnaissanceResult produces headers=None.

    This explicitly tests the architecture limitation where ReconnaissanceResult
    only stores presence metadata and does not carry raw HTTP headers.
    """
    now = datetime.now(timezone.utc)
    recon = ReconnaissanceResult(
        schema_version="1",
        target_scheme="https",
        target_hostname="example.test",
        target_port=443,
        request_count=1,
        status_code=200,
        content_type="text_html",
        bytes_received=100,
        selected_headers={"content_type": "present"},  # Recon only tracks allowed presence markers
        warnings=(),
        errors=(),
        execution_id=uuid4(),
        stage_name="reconnaissance",
        stage_version="2b",
        execution_status=ExecutionStatus.COMPLETED,
        started_at=now,
        finished_at=now,
        duration_ms=10,
    )

    evidence = VulnerabilityEvidence.from_reconnaissance_result(recon)
    assert evidence.headers is None

    # When evaluated through the detector, all header rules produce INSUFFICIENT_EVIDENCE
    detector = VulnerabilityDetector()
    findings = detector.detect(evidence)

    header_rule_ids = {"WEB-HEADER-001", "WEB-HEADER-002", "WEB-HEADER-003", "WEB-HEADER-004"}
    insufficient_header_findings = [
        f for f in findings
        if f.rule_id in header_rule_ids and f.status == FindingStatus.INSUFFICIENT_EVIDENCE
    ]
    # All 4 header rules must be insufficient because headers are unavailable
    assert len(insufficient_header_findings) == 4
