"""Minimal request and response schemas for target and assessment metadata."""

from datetime import datetime, timezone
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    field_serializer,
    field_validator,
)
from pydantic.networks import HttpUrl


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

    @field_validator("base_url")
    @classmethod
    def require_http_url_with_hostname(cls, value: str) -> str:
        try:
            http_url_adapter.validate_python(value)
        except ValueError as exc:
            raise ValueError(
                "must be an absolute HTTP or HTTPS URL with a hostname"
            ) from exc
        return value


class TargetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    base_url: str
    created_at: datetime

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

    @field_serializer("created_at", "started_at", "completed_at")
    def serialize_timestamps(self, value: datetime | None) -> datetime | None:
        return _as_utc(value) if value is not None else None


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

    @field_serializer("created_at")
    def serialize_created_at(self, value: datetime) -> datetime:
        return _as_utc(value)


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


class ReportSummaryRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    overall_risk: str
    risk_description: str
    total_findings: int
    severity_counts: dict[str, int]
    category_counts: dict[str, int]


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

    @field_serializer("generated_at")
    def serialize_generated_at(self, value: datetime) -> datetime:
        return _as_utc(value)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)
