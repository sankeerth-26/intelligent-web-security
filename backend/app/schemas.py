"""Minimal request and response schemas for target and assessment metadata."""

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    field_serializer,
    field_validator,
)
from pydantic.networks import HttpUrl

from app.url_privacy import (
    check_new_url,
    contains_secret,
    mask_path,
    mask_url,
    redact_url,
)


http_url_adapter = TypeAdapter(HttpUrl)


class TargetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(max_length=160)
    base_url: str = Field(max_length=2048)

    @field_validator("name", "base_url", mode="before")
    @classmethod
    def trim_and_reject_empty(cls, value: Any) -> Any:
        if isinstance(value, str):
            value = value.strip()
            if not value:
                raise ValueError("must not be empty or whitespace")
        return value

    @field_validator("name")
    @classmethod
    def reject_secret_url_as_name(cls, value: str) -> str:
        """A URL pasted into the name must not get around the URL check."""
        if "://" in value and contains_secret(value):
            raise ValueError("must not contain a URL with passwords, tokens or keys")
        return value

    @field_validator("base_url")
    @classmethod
    def require_http_url_with_hostname(cls, value: str) -> str:
        try:
            http_url_adapter.validate_python(value)
        except ValueError as exc:
            raise ValueError(
                "must be an absolute HTTP or HTTPS URL with a hostname"
            ) from exc
        check_new_url(value)
        return value


class TargetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    base_url: str
    created_at: datetime

    @field_serializer("base_url")
    def hide_secrets(self, value: str) -> str:
        """Show the URL without query values, or secrets saved in the past."""
        return mask_url(value)

    @field_serializer("created_at")
    def serialize_created_at(self, value: datetime) -> datetime:
        return _as_utc(value)


class AssessmentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    target_application_id: int
    status: str
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    outcome: str | None = None
    error_code: str | None = None
    execution_mode: str
    lab_profile: str | None = None
    target_version: str | None = None

    @field_serializer("created_at", "started_at", "completed_at")
    def serialize_timestamps(self, value: datetime | None) -> datetime | None:
        return _as_utc(value) if value is not None else None


class LabApprovalCreate(BaseModel):
    """An explicit approval. It names the address, but cannot choose another one."""

    model_config = ConfigDict(extra="forbid")

    origin: str = Field(max_length=64)
    confirmation: Literal["I am authorized to assess this local application"]


class LabApprovalRead(BaseModel):
    assessment_id: int
    origin: str
    application: str
    max_requests: int
    expires_at: datetime


class FindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    assessment_id: int
    finding_id: str
    rule_id: str
    target_path: str
    affected_component: str
    status: str
    confidence: str
    title: str
    category: str
    remediation_reference: str
    evidence: str | None = None
    created_at: datetime
    execution_mode: str

    @field_serializer("target_path")
    def hide_path_secrets(self, value: str) -> str:
        return mask_path(value)

    @field_serializer("affected_component")
    def hide_component_secrets(self, value: str) -> str:
        return redact_url(value)

    @field_serializer("created_at")
    def serialize_created_at(self, value: datetime) -> datetime:
        return _as_utc(value)


class CvssScoreRead(BaseModel):
    """A scenario-based CVSS estimate, calculated from the vector of the rule."""

    model_config = ConfigDict(from_attributes=True)

    version: str
    score: float
    rating: str
    vector: str


class FindingOverviewRead(BaseModel):
    """A finding with its owning assessment and target, for cross-target views."""

    id: int
    assessment_id: int
    target_id: int
    target_name: str
    rule_id: str
    title: str
    category: str
    classification: str
    severity: str
    confidence: str
    affected_component: str
    target_path: str
    created_at: datetime
    execution_mode: str
    evidence_summary: str | None = None
    remediation_title: str
    cvss: CvssScoreRead | None
    cvss_note: str

    @field_serializer("created_at")
    def serialize_created_at(self, value: datetime) -> datetime:
        return _as_utc(value)


class DetectionRuleRead(BaseModel):
    rule_id: str
    title: str
    category: str
    severity: str


class SimulationTargetRead(BaseModel):
    url: str
    description: str


class LocalLabRead(BaseModel):
    """What an approval would allow. The dashboard shows this and cannot change it."""

    origin: str
    application: str
    profile: str
    requests: list[str]
    max_requests: int
    approval_seconds: int
    confirmation: str


class SystemInfoRead(BaseModel):
    environment: str
    database_available: bool
    execution_mode: str
    simulation_mode: bool
    live_scanning_available: bool
    transport: str
    rules: list[DetectionRuleRead]
    simulation_targets: list[SimulationTargetRead]
    # None while lab mode is off. The other fields describe the simulated mode.
    local_lab: LocalLabRead | None


class RemediationGuidanceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    reference: str
    title: str
    summary: str
    configuration_example: str
    verification_steps: str
    caveats: str
    priority: int
    severity: str
    advisory_notice: str


class ReportFindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    finding_id: str
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    affected_component: str
    target_path: str
    status: str
    evidence: dict[str, Any] | None = None
    remediation: RemediationGuidanceRead
    classification: str
    evidence_summary: str | None = None
    created_at: datetime | None = None
    cvss: CvssScoreRead | None
    cvss_note: str

    @field_serializer("created_at")
    def serialize_created_at(self, value: datetime | None) -> datetime | None:
        return _as_utc(value) if value is not None else None


class ReportSummaryRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    overall_risk: str
    risk_description: str
    total_findings: int
    severity_counts: dict[str, int]
    category_counts: dict[str, int]
    confirmed_findings: int
    potential_findings: int
    inconclusive_findings: int


class AssessmentReportRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    report_id: str
    assessment_id: int
    target_id: int
    target_name: str
    target_base_url: str
    status: str
    outcome: str | None = None
    error_code: str | None = None
    generated_at: datetime
    summary: ReportSummaryRead
    findings: list[ReportFindingRead]
    recommendations: list[RemediationGuidanceRead]
    advisory_notice: str
    execution_mode: str
    mode_notice: str
    lab_profile: str | None = None
    target_version: str | None = None
    not_evaluated: list[str]

    @field_serializer("generated_at")
    def serialize_generated_at(self, value: datetime) -> datetime:
        return _as_utc(value)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)
