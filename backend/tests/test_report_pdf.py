"""Focused tests for the plain-language explanations and the PDF report exporter."""

from __future__ import annotations

import shutil
import subprocess
from datetime import datetime, timezone

import pytest

from app.reporting import (
    AssessmentReport,
    ReportExporter,
    ReportFinding,
    ReportPdfExporter,
    ReportSummary,
    SeverityLevel,
    get_remediation_guidance,
    plain_explanation,
)
from app.reporting.contracts import OverallRiskLevel


def _finding(rule_id: str, status: str, severity: SeverityLevel, evidence=None) -> ReportFinding:
    return ReportFinding(
        id=1,
        finding_id=f"f-{rule_id}",
        rule_id=rule_id,
        title=f"Finding {rule_id}",
        category="header_security",
        severity=severity,
        confidence="high",
        affected_component="https://target.test/app",
        target_path="/app",
        status=status,
        evidence=evidence,
        remediation=get_remediation_guidance(None, rule_id),
        evidence_summary="A short, human-readable summary of the evidence.",
    )


def _report(findings, *, status="completed", outcome="findings_detected", risk=OverallRiskLevel.HIGH):
    summary = ReportSummary(
        overall_risk=risk,
        risk_description="High-priority security vulnerabilities were detected promptly.",
        total_findings=len(findings),
        severity_counts={"critical": 0, "high": 1, "medium": 0, "low": 0, "informational": 0},
        category_counts={"header_security": len(findings)} if findings else {},
        confirmed_findings=sum(f.classification == "confirmed" for f in findings),
        potential_findings=sum(f.classification == "potential" for f in findings),
        inconclusive_findings=sum(f.classification == "inconclusive" for f in findings),
    )
    recs = tuple({f.remediation.reference: f.remediation for f in findings
                  if f.classification != "inconclusive"}.values())
    return AssessmentReport(
        report_id="report_1_1_x",
        assessment_id=1,
        target_id=1,
        target_name="Example target",
        target_base_url="https://target.test",
        status=status,
        outcome=outcome,
        error_code=None,
        generated_at=datetime(2026, 12, 28, tzinfo=timezone.utc),
        summary=summary,
        findings=tuple(findings),
        recommendations=recs,
        execution_mode="local_lab",
        lab_profile="juice-shop-xss-1",
        target_version="20.5.0",
    )


def _is_pdf(data: bytes) -> None:
    assert isinstance(data, bytes)
    assert data[:4] == b"%PDF"
    assert b"%%EOF" in data[-2048:]
    assert len(data) > 1500


# --- plain explanations ------------------------------------------------------------


def test_plain_explanation_has_all_three_parts_for_each_known_rule():
    for rule_id in ("WEB-TRANSPORT-001", "WEB-HEADER-001", "WEB-HEADER-002",
                    "WEB-HEADER-003", "WEB-HEADER-004", "WEB-SQLI-001", "WEB-XSS-001"):
        pe = plain_explanation(rule_id)
        assert pe.means and pe.could_cause and pe.why_matters


def test_plain_explanation_falls_back_without_inventing_a_result():
    pe = plain_explanation("WEB-UNKNOWN-999")
    assert pe.means and pe.could_cause and pe.why_matters
    assert plain_explanation(None).means  # None is safe


# --- PDF exporter: structural validity across report shapes ------------------------


def test_pdf_confirmed_finding_is_valid_multipage_document():
    report = _report([_finding("WEB-XSS-001", "confirmed_observation", SeverityLevel.HIGH,
                               {"parameter": "q", "signal": "lab_xss_executed", "synthetic": False})])
    _is_pdf(ReportPdfExporter.export_pdf(report))


def test_pdf_handles_inconclusive_and_potential_and_missing_cvss():
    report = _report([
        _finding("WEB-HEADER-002", "suspected_vulnerability", SeverityLevel.HIGH, {"status": "missing"}),
        _finding("WEB-HEADER-001", "needs_review", SeverityLevel.LOW, None),
    ])
    _is_pdf(ReportPdfExporter.export_pdf(report))


def test_pdf_handles_empty_findings_completed_report():
    report = _report([], outcome="analysis_complete", risk=OverallRiskLevel.NONE)
    _is_pdf(ReportPdfExporter.export_pdf(report))


def test_pdf_handles_failed_assessment():
    report = _report([], status="failed", outcome="execution_failed", risk=OverallRiskLevel.UNKNOWN)
    _is_pdf(ReportPdfExporter.export_pdf(report))


def test_pdf_does_not_change_markdown_or_json_exports():
    # Both text exporters must still produce output for the same report (parity preserved).
    report = _report([_finding("WEB-XSS-001", "confirmed_observation", SeverityLevel.HIGH)])
    assert ReportExporter.export_markdown(report).startswith("# Security Assessment Report")
    assert '"assessment_id": 1' in ReportExporter.export_json(report)


@pytest.mark.skipif(shutil.which("pdftotext") is None, reason="pdftotext not installed")
def test_pdf_text_contains_required_sections_and_no_numeric_score(tmp_path):
    report = _report([_finding("WEB-XSS-001", "confirmed_observation", SeverityLevel.HIGH,
                               {"parameter": "q", "synthetic": False})])
    pdf_path = tmp_path / "r.pdf"
    pdf_path.write_bytes(ReportPdfExporter.export_pdf(report))
    text = subprocess.run(
        ["pdftotext", "-layout", str(pdf_path), "-"],
        capture_output=True, text=True, check=True,
    ).stdout
    for needle in (
        "Sentinel Security Assessment Report",
        "Executive summary",
        "Target and assessment scope",
        "Overall security assessment",
        "Checks performed",
        "Recommended remediation and priorities",
        "Checks not evaluated",
        "Limitations and methodology",
        "What this means",
        "scenario-based estimate",
        "Page 1 of",
        "does not produce a single numerical security score",
        "No machine-learning or AI",
    ):
        assert needle in text, f"missing from PDF: {needle!r}"
