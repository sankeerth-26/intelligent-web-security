"""Stage 2G reporting package."""

from .contracts import (
    HUMAN_VERIFICATION_ADVISORY,
    AssessmentReport,
    FindingClassification,
    OverallRiskLevel,
    RemediationGuidance,
    ReportFinding,
    ReportSummary,
    SeverityLevel,
    classify_finding_status,
)
from .cvss import CvssScore, assess_cvss
from .evidence import describe_evidence
from .explanations import PlainExplanation, plain_explanation
from .exporter import ReportExporter
from .pdf import ReportPdfExporter
from .remediation import get_remediation_guidance
from .service import (
    AssessmentInProgressError,
    AssessmentNotFoundError,
    ReportingError,
    ReportingService,
    calculate_overall_risk,
    parse_and_validate_evidence,
    rule_to_severity,
)

__all__ = [
    "AssessmentInProgressError",
    "AssessmentNotFoundError",
    "AssessmentReport",
    "CvssScore",
    "FindingClassification",
    "HUMAN_VERIFICATION_ADVISORY",
    "OverallRiskLevel",
    "PlainExplanation",
    "RemediationGuidance",
    "ReportExporter",
    "ReportPdfExporter",
    "ReportFinding",
    "ReportSummary",
    "ReportingError",
    "ReportingService",
    "SeverityLevel",
    "assess_cvss",
    "calculate_overall_risk",
    "classify_finding_status",
    "describe_evidence",
    "get_remediation_guidance",
    "parse_and_validate_evidence",
    "plain_explanation",
    "rule_to_severity",
]
