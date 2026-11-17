"""Stage 2G domain contracts for recommendations and assessment reporting."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, Mapping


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


@dataclass(frozen=True, slots=True)
class ReportSummary:
    """Structured executive summary of assessment findings and overall risk."""

    overall_risk: OverallRiskLevel
    risk_description: str
    total_findings: int
    severity_counts: dict[str, int]
    category_counts: dict[str, int]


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
