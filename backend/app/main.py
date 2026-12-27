import logging
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Path, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.assessment_runner import (
    AssessmentRunner,
    create_default_assessment_runner,
    recover_interrupted_assessments,
)
from app.config import get_settings
from app.database import SessionLocal, database_is_available, get_db
from app.models import (
    Assessment,
    TargetApplication,
    VulnerabilityFindingRecord,
    utc_now,
)
from app.reporting import (
    AssessmentInProgressError,
    AssessmentNotFoundError,
    ReportExporter,
    ReportingService,
    classify_finding_status,
    describe_evidence,
    parse_and_validate_evidence,
    rule_to_severity,
)
from app.reporting.remediation import get_remediation_guidance
from app.schemas import (
    AssessmentRead,
    AssessmentReportRead,
    DetectionRuleRead,
    FindingOverviewRead,
    FindingRead,
    SimulationTargetRead,
    SystemInfoRead,
    TargetCreate,
    TargetRead,
)
from app.simulation import EXECUTION_MODE, SYNTHETIC_SCENARIOS
from app.url_privacy import mask_path, redact_url
from app.vulnerability_detection import DEFAULT_RULES, SIMULATION_RULES

logger = logging.getLogger(__name__)


def _recover_interrupted_runs() -> None:
    if not database_is_available():
        return
    try:
        recovered = recover_interrupted_assessments(SessionLocal)
    except SQLAlchemyError:
        # For example, migrations have not been applied yet.
        logger.warning("Interrupted assessments could not be checked at startup.")
        return
    if recovered:
        logger.warning("Marked %d interrupted assessment(s) as failed.", recovered)


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not database_is_available():
        logger.warning(
            "Database connectivity check failed during startup; "
            "readiness endpoint (/api/health/db) will report 503 until database is available."
        )
    # Initialize default assessment runner during normal application startup
    if not hasattr(app.state, "assessment_runner") or app.state.assessment_runner is None:
        if get_db not in app.dependency_overrides:
            _recover_interrupted_runs()
            app.state.assessment_runner = create_default_assessment_runner(
                simulation_mode=settings.simulation_mode
            )
    yield


settings = get_settings()

app = FastAPI(title="Intelligent Web Security API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_allowed_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@app.exception_handler(SQLAlchemyError)
async def database_error_handler(
    _request: Request, _exc: SQLAlchemyError
) -> JSONResponse:
    return JSONResponse(
        status_code=500,
        content={"detail": "An unexpected database error occurred"},
    )


@app.exception_handler(RequestValidationError)
async def validation_error_handler(
    _request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Name the invalid field without repeating what was sent.

    A rejected target URL may contain a password.
    """
    return JSONResponse(
        status_code=422,
        content={
            "detail": [
                {"type": error["type"], "loc": error["loc"], "msg": error["msg"]}
                for error in exc.errors()
            ]
        },
    )


async def require_empty_body(request: Request) -> None:
    if await request.body():
        raise HTTPException(status_code=422, detail="Request body must be empty")


def get_assessment_runner() -> AssessmentRunner | None:
    return getattr(app.state, "assessment_runner", None)


DbSession = Annotated[Session, Depends(get_db)]
EmptyBody = Annotated[None, Depends(require_empty_body)]
RunnerDep = Annotated[AssessmentRunner | None, Depends(get_assessment_runner)]



@app.get("/api/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/health/db")
async def database_health() -> dict[str, str]:
    if not database_is_available():
        raise HTTPException(
            status_code=503,
            detail={"status": "error", "database": "unavailable"},
        )
    return {"status": "ok", "database": "connected"}


@app.get("/api/system", response_model=SystemInfoRead)
def system_info(runner: RunnerDep = None) -> SystemInfoRead:
    """Describe the active configuration and what this system can really do."""
    simulation_mode = runner is not None and runner.simulation_mode
    return SystemInfoRead(
        environment=settings.environment,
        database_available=database_is_available(),
        execution_mode=EXECUTION_MODE,
        simulation_mode=simulation_mode,
        live_scanning_available=False,
        transport="FakeReconnaissanceTransport",
        rules=[
            DetectionRuleRead(
                rule_id=rule.rule_id,
                title=get_remediation_guidance(None, rule.rule_id).title,
                category=rule.category,
                severity=rule_to_severity(rule.rule_id).value,
            )
            for rule in (SIMULATION_RULES if simulation_mode else DEFAULT_RULES)
        ],
        simulation_targets=[
            SimulationTargetRead(url=s.url, description=s.description)
            for s in SYNTHETIC_SCENARIOS
        ]
        if simulation_mode
        else [],
    )


@app.post("/api/targets", response_model=TargetRead, status_code=201)
def create_target(payload: TargetCreate, session: DbSession) -> TargetApplication:
    target = TargetApplication(name=payload.name, base_url=payload.base_url)
    session.add(target)
    session.commit()
    session.refresh(target)
    return target


@app.get("/api/targets", response_model=list[TargetRead])
def list_targets(session: DbSession) -> list[TargetApplication]:
    statement = select(TargetApplication).order_by(TargetApplication.id)
    return list(session.scalars(statement))


@app.get("/api/targets/{target_id}", response_model=TargetRead)
def get_target(
    target_id: Annotated[int, Path(gt=0)], session: DbSession
) -> TargetApplication:
    target = session.get(TargetApplication, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")
    return target


@app.post(
    "/api/targets/{target_id}/assessments",
    response_model=AssessmentRead,
    status_code=201,
)
def create_assessment(
    target_id: Annotated[int, Path(gt=0)],
    session: DbSession,
    _empty_body: EmptyBody,
) -> Assessment:
    if session.get(TargetApplication, target_id) is None:
        raise HTTPException(status_code=404, detail="Target not found")
    assessment = Assessment(target_application_id=target_id, status="pending")
    session.add(assessment)
    session.commit()
    session.refresh(assessment)
    return assessment


@app.get(
    "/api/targets/{target_id}/assessments", response_model=list[AssessmentRead]
)
def list_assessments(
    target_id: Annotated[int, Path(gt=0)], session: DbSession
) -> list[Assessment]:
    if session.get(TargetApplication, target_id) is None:
        raise HTTPException(status_code=404, detail="Target not found")
    statement = (
        select(Assessment)
        .where(Assessment.target_application_id == target_id)
        .order_by(Assessment.id)
    )
    return list(session.scalars(statement))


@app.get("/api/assessments", response_model=list[AssessmentRead])
def list_all_assessments(session: DbSession) -> list[Assessment]:
    return list(session.scalars(select(Assessment).order_by(Assessment.id.desc())))


@app.get("/api/findings", response_model=list[FindingOverviewRead])
def list_all_findings(session: DbSession) -> list[FindingOverviewRead]:
    statement = (
        select(VulnerabilityFindingRecord, TargetApplication)
        .join(Assessment, VulnerabilityFindingRecord.assessment_id == Assessment.id)
        .join(
            TargetApplication,
            Assessment.target_application_id == TargetApplication.id,
        )
        .order_by(VulnerabilityFindingRecord.id.desc())
    )
    return [
        FindingOverviewRead(
            id=finding.id,
            assessment_id=finding.assessment_id,
            target_id=target.id,
            target_name=target.name,
            rule_id=finding.rule_id,
            title=finding.title,
            category=finding.category,
            classification=classify_finding_status(finding.status).value,
            severity=rule_to_severity(finding.rule_id).value,
            confidence=finding.confidence,
            affected_component=redact_url(finding.affected_component),
            target_path=mask_path(finding.target_path),
            created_at=finding.created_at,
            evidence_summary=describe_evidence(
                parse_and_validate_evidence(finding.evidence)
            ),
            remediation_title=get_remediation_guidance(
                finding.remediation_reference, finding.rule_id
            ).title,
        )
        for finding, target in session.execute(statement)
    ]


@app.get("/api/assessments/{assessment_id}", response_model=AssessmentRead)
def get_assessment(
    assessment_id: Annotated[int, Path(gt=0)], session: DbSession
) -> Assessment:
    assessment = session.get(Assessment, assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return assessment


def transition_assessment(
    assessment_id: int,
    expected_status: str,
    next_status: str,
    timestamp_field: str,
    conflict_detail: str,
    session: Session,
) -> Assessment:
    result = session.execute(
        update(Assessment)
        .where(
            Assessment.id == assessment_id,
            Assessment.status == expected_status,
        )
        .values(status=next_status, **{timestamp_field: utc_now()})
    )
    if result.rowcount != 1:
        session.rollback()
        if session.get(Assessment, assessment_id) is None:
            raise HTTPException(status_code=404, detail="Assessment not found")
        raise HTTPException(status_code=409, detail=conflict_detail)

    session.commit()
    assessment = session.get(Assessment, assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return assessment


@app.post(
    "/api/assessments/{assessment_id}/start", response_model=AssessmentRead
)
async def start_assessment(
    assessment_id: Annotated[int, Path(gt=0)],
    session: DbSession,
    background_tasks: BackgroundTasks,
    _empty_body: EmptyBody,
    runner: RunnerDep = None,
) -> Assessment:
    if runner is None:
        if (
            get_db in app.dependency_overrides
            and get_assessment_runner not in app.dependency_overrides
        ):
            return transition_assessment(
                assessment_id=assessment_id,
                expected_status="pending",
                next_status="running",
                timestamp_field="started_at",
                conflict_detail="Assessment cannot be started from its current state",
                session=session,
            )
        raise HTTPException(
            status_code=503,
            detail="Assessment runner is unavailable",
        )

    assessment = transition_assessment(
        assessment_id=assessment_id,
        expected_status="pending",
        next_status="running",
        timestamp_field="started_at",
        conflict_detail="Assessment cannot be started from its current state",
        session=session,
    )
    background_tasks.add_task(runner.run_assessment, assessment_id)
    return assessment


@app.post(
    "/api/assessments/{assessment_id}/complete", response_model=AssessmentRead
)
def complete_assessment(
    assessment_id: Annotated[int, Path(gt=0)],
    session: DbSession,
    _empty_body: EmptyBody,
) -> Assessment:
    return transition_assessment(
        assessment_id=assessment_id,
        expected_status="running",
        next_status="completed",
        timestamp_field="completed_at",
        conflict_detail="Assessment cannot be completed from its current state",
        session=session,
    )


@app.post("/api/assessments/{assessment_id}/fail", response_model=AssessmentRead)
def fail_assessment(
    assessment_id: Annotated[int, Path(gt=0)],
    session: DbSession,
    _empty_body: EmptyBody,
) -> Assessment:
    return transition_assessment(
        assessment_id=assessment_id,
        expected_status="running",
        next_status="failed",
        timestamp_field="completed_at",
        conflict_detail="Assessment cannot be failed from its current state",
        session=session,
    )


@app.get(
    "/api/assessments/{assessment_id}/findings",
    response_model=list[FindingRead],
)
def list_findings(
    assessment_id: Annotated[int, Path(gt=0)], session: DbSession
) -> list[VulnerabilityFindingRecord]:
    if session.get(Assessment, assessment_id) is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    statement = (
        select(VulnerabilityFindingRecord)
        .where(VulnerabilityFindingRecord.assessment_id == assessment_id)
        .order_by(VulnerabilityFindingRecord.id)
    )
    return list(session.scalars(statement))


@app.get(
    "/api/assessments/{assessment_id}/report",
    response_model=AssessmentReportRead,
)
def get_assessment_report(
    assessment_id: Annotated[int, Path(gt=0)], session: DbSession
) -> AssessmentReportRead:
    service = ReportingService(session)
    try:
        report = service.generate_report(assessment_id)
    except AssessmentNotFoundError:
        raise HTTPException(status_code=404, detail="Assessment not found")
    except AssessmentInProgressError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    return report


@app.get("/api/assessments/{assessment_id}/report/export")
def export_assessment_report(
    assessment_id: Annotated[int, Path(gt=0)],
    session: DbSession,
    format: Annotated[str, Query()] = "markdown",
) -> Response:
    fmt = format.strip().lower()
    if fmt not in ("markdown", "json"):
        raise HTTPException(
            status_code=422,
            detail="Unsupported export format. Supported formats are: 'markdown', 'json'.",
        )

    service = ReportingService(session)
    try:
        report = service.generate_report(assessment_id)
    except AssessmentNotFoundError:
        raise HTTPException(status_code=404, detail="Assessment not found")
    except AssessmentInProgressError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    now_str = utc_now().strftime("%Y%m%dT%H%M%SZ")
    if fmt == "markdown":
        content = ReportExporter.export_markdown(report)
        media_type = "text/markdown; charset=utf-8"
        filename = f"security_report_assessment_{assessment_id}_{now_str}.md"
    else:
        content = ReportExporter.export_json(report)
        media_type = "application/json; charset=utf-8"
        filename = f"security_report_assessment_{assessment_id}_{now_str}.json"

    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
    }
    return Response(content=content, media_type=media_type, headers=headers)
