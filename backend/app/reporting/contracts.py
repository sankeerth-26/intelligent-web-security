"""Stage 2G domain contracts for recommendations and assessment reporting."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, Mapping

from app.execution_mode import ExecutionMode, checks_not_evaluated, notice_for

from .cvss import CvssScore, assess_cvss


class SeverityLevel(StrEnum):
    """Standardized finding vulnerability severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class OverallRiskLevel(StrEnum):
    """Standardized aggregate risk level for an assessment.

    Failed or insufficiently assessed assessments evaluate to UNKNOWN.
    A completed assessment with zero findings evaluates to NONE.
    """

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"
    UNKNOWN = "unknown"


HUMAN_VERIFICATION_ADVISORY = (
    "Remediation recommendations are automated technical guidance and must be "
    "reviewed, validated, and tested by human security engineers in a staging "
    "environment prior to production deployment. Automated recommendations must "
    "never be treated as verified security fixes."
)


class FindingClassification(StrEnum):
    """How far the collected evidence supports a finding."""

    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    INCONCLUSIVE = "inconclusive"


def classify_finding_status(status: str) -> FindingClassification:
    """Map a stored finding status; unrecognized values are never confirmed."""
    if status == "confirmed_observation":
        return FindingClassification.CONFIRMED
    if status == "suspected_vulnerability":
        return FindingClassification.POTENTIAL
    return FindingClassification.INCONCLUSIVE


_EVALUATED_OUTCOMES = frozenset({"findings_detected", "analysis_complete"})


def checks_were_evaluated(status: str, outcome: str | None) -> bool:
    """Return True only if the detection rules ran to the end.

    An assessment can be completed by hand, without a run. It then has no
    outcome, and its lack of findings says nothing about the target.
    """
    return status == "completed" and outcome in _EVALUATED_OUTCOMES


def unevaluated_cause(outcome: str | None) -> str:
    """Say why a completed assessment has no evaluated checks.

    Only a run records an outcome, so a completion without one was made by hand.
    """
    if outcome is None:
        return "This assessment was marked as completed by hand, without a finished run."
    return "This assessment ran, but did not collect enough evidence."


@dataclass(frozen=True, slots=True)
class RemediationGuidance:
    """Actionable remediation guidance mapped to a rule or finding."""

    reference: str
    title: str
    summary: str
    configuration_example: str
    verification_steps: str
    caveats: str
    priority: int = 1
    severity: SeverityLevel = SeverityLevel.INFORMATIONAL
    advisory_notice: str = HUMAN_VERIFICATION_ADVISORY


@dataclass(frozen=True, slots=True)
class ReportFinding:
    """Enriched vulnerability finding record included in an assessment report."""

    id: int
    finding_id: str
    rule_id: str
    title: str
    category: str
    severity: SeverityLevel
    confidence: str  # Preserves Stage 2C evidence confidence ('high', 'medium', 'low')
    affected_component: str
    target_path: str
    status: str
    evidence: Mapping[str, Any] | None
    remediation: RemediationGuidance
    created_at: datetime | None = None
    evidence_summary: str | None = None
    classification: str = field(init=False)
    # Derived like the classification. Separate from severity and confidence.
    cvss: CvssScore | None = field(init=False)
    cvss_note: str = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "classification", classify_finding_status(self.status).value
        )
        assessed = assess_cvss(self.rule_id, self.classification, self.evidence)
        object.__setattr__(self, "cvss", assessed.score)
        object.__setattr__(self, "cvss_note", assessed.note)


@dataclass(frozen=True, slots=True)
class ReportSummary:
    """Structured executive summary of assessment findings and overall risk.

    ``total_findings`` and ``category_counts`` cover every recorded item.
    ``severity_counts`` covers confirmed findings only.
    """

    overall_risk: OverallRiskLevel
    risk_description: str
    total_findings: int
    severity_counts: dict[str, int]
    category_counts: dict[str, int]
    confirmed_findings: int = 0
    potential_findings: int = 0
    inconclusive_findings: int = 0


@dataclass(frozen=True, slots=True)
class AssessmentReport:
    """Complete, structured security assessment report."""

    report_id: str
    assessment_id: int
    target_id: int
    target_name: str
    target_base_url: str
    status: str
    outcome: str | None
    error_code: str | None
    generated_at: datetime
    summary: ReportSummary
    findings: tuple[ReportFinding, ...]
    recommendations: tuple[RemediationGuidance, ...]
    advisory_notice: str = HUMAN_VERIFICATION_ADVISORY
    execution_mode: str = ExecutionMode.SIMULATED.value
    lab_profile: str | None = None
    target_version: str | None = None
    # Derived, so a report cannot carry the notice of another mode.
    mode_notice: str = field(init=False)
    not_evaluated: tuple[str, ...] = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "mode_notice", notice_for(self.execution_mode))
        object.__setattr__(
            self,
            "not_evaluated",
            checks_not_evaluated(
                self.execution_mode,
                rules_ran=checks_were_evaluated(self.status, self.outcome),
                lab_profile=self.lab_profile,
            ),
        )
