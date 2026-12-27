"""Stage 2G report generation service and risk scoring engine."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Mapping
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Assessment, TargetApplication, VulnerabilityFindingRecord, utc_now
from app.execution_mode import checks_not_evaluated
from app.url_privacy import mask_path, redact_url
from .contracts import (
    HUMAN_VERIFICATION_ADVISORY,
    AssessmentReport,
    FindingClassification,
    OverallRiskLevel,
    RemediationGuidance,
    ReportFinding,
    ReportSummary,
    SeverityLevel,
    checks_were_evaluated,
    unevaluated_cause,
)
from .evidence import describe_evidence
from .remediation import get_remediation_guidance


class ReportingError(Exception):
    """Base error for reporting operations."""


class AssessmentNotFoundError(ReportingError):
    """Assessment was not found in the database."""


class AssessmentInProgressError(ReportingError):
    """Assessment report cannot be generated while execution is in progress."""


_RULE_SEVERITY_MAP: dict[str, SeverityLevel] = {
    "WEB-TRANSPORT-001": SeverityLevel.HIGH,
    "WEB-HEADER-002": SeverityLevel.HIGH,
    "WEB-HEADER-004": SeverityLevel.MEDIUM,
    "WEB-HEADER-003": SeverityLevel.MEDIUM,
    "WEB-HEADER-001": SeverityLevel.LOW,
    "WEB-SQLI-001": SeverityLevel.CRITICAL,
    "WEB-XSS-001": SeverityLevel.HIGH,
}


def rule_to_severity(rule_id: str) -> SeverityLevel:
    """Resolve standardized severity for a rule."""
    return _RULE_SEVERITY_MAP.get(rule_id.strip(), SeverityLevel.INFORMATIONAL)


def calculate_overall_risk(
    status: str,
    outcome: str | None,
    findings: list[ReportFinding],
) -> tuple[OverallRiskLevel, str]:
    """Calculate the overall risk level and descriptive summary.

    Enforces mandatory Stage 2G rules:
    - Only successfully completed assessments with recognized valid outcomes may receive
      a calculated risk level (CRITICAL, HIGH, MEDIUM, LOW, or NONE).
    - Unexpected statuses, unrecognized outcomes, failed, pending, running, or insufficiently
      assessed cases must ALWAYS produce UNKNOWN, never NONE or LOW.
    - Completed targets with zero findings evaluate to NONE (with an explicit non-misleading disclaimer).
    - Confirmed findings evaluate to the highest confirmed severity.
    - Potential or inconclusive findings alone evaluate to UNKNOWN: they are
      neither proof of a weakness nor proof of its absence. Next to confirmed
      findings they are named in the description.
    """
    # Strict gate: status must be exactly 'completed' and outcome must be a recognized valid completed outcome
    if not checks_were_evaluated(status, outcome):
        if status == "completed" and not findings:
            return (
                OverallRiskLevel.UNKNOWN,
                f"{unevaluated_cause(outcome)} No security checks were evaluated. The absence "
                "of findings is not a clean result; security risk could not be determined.",
            )
        return (
            OverallRiskLevel.UNKNOWN,
            "Assessment did not complete successfully with a recognized outcome; "
            "security risk could not be reliably determined.",
        )

    if not findings:
        return (
            OverallRiskLevel.NONE,
            "No vulnerability findings were detected during offline evaluation. "
            "Evaluated security controls met baseline checks; this does not claim "
            "or guarantee the target is completely secure against un-evaluated attack vectors.",
        )

    confirmed = [
        f for f in findings if f.classification == FindingClassification.CONFIRMED
    ]
    if not confirmed:
        return (
            OverallRiskLevel.UNKNOWN,
            "No weakness was confirmed, but some checks were inconclusive or need "
            "manual review; security risk could not be reliably determined.",
        )

    # Unresolved checks can only raise the risk, so they must not be hidden.
    unresolved = len(confirmed) < len(findings)
    note = (
        " Other checks were inconclusive or need manual review, so the risk may be higher."
        if unresolved
        else ""
    )
    severities = {f.severity for f in confirmed}
    if SeverityLevel.CRITICAL in severities:
        return (
            OverallRiskLevel.CRITICAL,
            "Critical security vulnerabilities were identified requiring immediate mitigation.",
        )
    if SeverityLevel.HIGH in severities:
        return (
            OverallRiskLevel.HIGH,
            "High-priority security vulnerabilities were detected that should be addressed promptly." + note,
        )
    if SeverityLevel.MEDIUM in severities:
        return (
            OverallRiskLevel.MEDIUM,
            "Medium-severity security vulnerabilities were detected that warrant scheduled remediation." + note,
        )
    if SeverityLevel.LOW in severities:
        return (
            OverallRiskLevel.LOW,
            "Low-severity defense-in-depth observations were identified." + note,
        )

    if unresolved:
        return (
            OverallRiskLevel.UNKNOWN,
            "Only informational observations were confirmed." + note,
        )

    return (
        OverallRiskLevel.NONE,
        "Only informational observations were recorded.",
    )


def parse_and_validate_evidence(raw_evidence: str | None) -> dict[str, Any] | None:
    """Safely parse and validate stored evidence JSON into a schema-compatible mapping."""
    if not raw_evidence or not str(raw_evidence).strip():
        return None

    try:
        parsed = json.loads(raw_evidence)
    except Exception:
        return {"raw": raw_evidence}

    if isinstance(parsed, dict):
        return parsed
    if parsed is None:
        return None
    # For JSON arrays, primitives (strings, numbers, booleans), wrap safely in raw field
    return {"raw": parsed}


class ReportingService:
    """Generates structured assessment reports and remediation recommendations."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def generate_report(self, assessment_id: int) -> AssessmentReport:
        """Generate a complete assessment report from stored database records."""
        assessment = self._session.get(Assessment, assessment_id)
        if assessment is None:
            raise AssessmentNotFoundError(f"Assessment {assessment_id} not found")

        # Refuse to generate reports for in-progress assessments
        if assessment.status in {"pending", "running"}:
            raise AssessmentInProgressError(
                f"Assessment {assessment_id} is currently in progress ({assessment.status}). "
                "Reports can only be generated for completed or failed assessments."
            )

        target = self._session.get(TargetApplication, assessment.target_application_id)
        target_name = target.name if target is not None else "Unknown Target"
        target_base_url = (
            redact_url(target.base_url) if target is not None else "Unknown URL"
        )

        finding_records = list(
            self._session.scalars(
                select(VulnerabilityFindingRecord)
                .where(VulnerabilityFindingRecord.assessment_id == assessment_id)
                .order_by(VulnerabilityFindingRecord.id)
            )
        )

        now = utc_now()
        report_findings: list[ReportFinding] = []
        recommendations_by_ref: dict[str, RemediationGuidance] = {}

        severity_counts = {
            SeverityLevel.CRITICAL.value: 0,
            SeverityLevel.HIGH.value: 0,
            SeverityLevel.MEDIUM.value: 0,
            SeverityLevel.LOW.value: 0,
            SeverityLevel.INFORMATIONAL.value: 0,
        }
        category_counts: dict[str, int] = {}

        for rec in finding_records:
            guidance = get_remediation_guidance(rec.remediation_reference, rec.rule_id)

            # Determine finding severity independently from remediation-reference validity:
            # Finding severity is governed by rule_to_severity(rec.rule_id) (or explicit record severity),
            # and is never downgraded or overridden by invalid or mismatched remediation metadata.
            raw_sev = getattr(rec, "severity", None)
            if isinstance(raw_sev, SeverityLevel):
                severity = raw_sev
            elif isinstance(raw_sev, str):
                try:
                    severity = SeverityLevel(raw_sev.lower())
                except ValueError:
                    severity = rule_to_severity(rec.rule_id)
            else:
                severity = rule_to_severity(rec.rule_id)

            # Update category counts
            cat_key = rec.category or "general"
            category_counts[cat_key] = category_counts.get(cat_key, 0) + 1

            # Parse and validate evidence safely
            parsed_evidence = parse_and_validate_evidence(rec.evidence)

            finding_entry = ReportFinding(
                id=rec.id,
                finding_id=rec.finding_id,
                rule_id=rec.rule_id,
                title=rec.title,
                category=rec.category,
                severity=severity,
                confidence=rec.confidence,
                affected_component=redact_url(rec.affected_component),
                target_path=mask_path(rec.target_path),
                status=rec.status,
                evidence=parsed_evidence,
                remediation=guidance,
                created_at=rec.created_at,
                evidence_summary=describe_evidence(parsed_evidence),
            )
            report_findings.append(finding_entry)

            # Only confirmed findings count towards severity
            if finding_entry.classification == FindingClassification.CONFIRMED:
                severity_counts[severity.value] += 1

            # An inconclusive check is no reason to recommend a change
            if finding_entry.classification == FindingClassification.INCONCLUSIVE:
                continue

            # Collect unique recommendations
            if guidance.reference not in recommendations_by_ref:
                recommendations_by_ref[guidance.reference] = guidance

        # Sort recommendations by priority (ascending) then title
        sorted_recommendations = sorted(
            recommendations_by_ref.values(),
            key=lambda r: (r.priority, r.title),
        )

        overall_risk, risk_description = calculate_overall_risk(
            assessment.status, assessment.outcome, report_findings
        )

        rules_ran = checks_were_evaluated(assessment.status, assessment.outcome)
        not_evaluated = checks_not_evaluated(
            assessment.execution_mode,
            rules_ran=rules_ran,
            lab_profile=assessment.lab_profile,
        )
        if not_evaluated and rules_ran:
            # Checks that did not run must never look like a clean result.
            if overall_risk == OverallRiskLevel.NONE:
                overall_risk = OverallRiskLevel.UNKNOWN
            risk_description += f" Not evaluated: {'; '.join(not_evaluated)}."

        def count(classification: FindingClassification) -> int:
            return sum(f.classification == classification for f in report_findings)

        summary = ReportSummary(
            overall_risk=overall_risk,
            risk_description=risk_description,
            total_findings=len(report_findings),
            severity_counts=severity_counts,
            category_counts=category_counts,
            confirmed_findings=count(FindingClassification.CONFIRMED),
            potential_findings=count(FindingClassification.POTENTIAL),
            inconclusive_findings=count(FindingClassification.INCONCLUSIVE),
        )

        # Unique report ID incorporating microsecond timestamp and unique suffix
        unique_suffix = uuid.uuid4().hex[:8]
        report_id = f"report_{assessment.id}_{assessment.target_application_id}_{now.strftime('%Y%m%d%H%M%S%f')}_{unique_suffix}"

        return AssessmentReport(
            report_id=report_id,
            assessment_id=assessment.id,
            target_id=assessment.target_application_id,
            target_name=target_name,
            target_base_url=target_base_url,
            status=assessment.status,
            outcome=assessment.outcome,
            error_code=assessment.error_code,
            generated_at=now,
            summary=summary,
            findings=tuple(report_findings),
            recommendations=tuple(sorted_recommendations),
            advisory_notice=HUMAN_VERIFICATION_ADVISORY,
            execution_mode=assessment.execution_mode,
            lab_profile=assessment.lab_profile,
            target_version=assessment.target_version,
        )
