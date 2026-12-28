import logging
import re
import signal
import threading
from collections.abc import Iterator
from contextlib import asynccontextmanager, contextmanager
from typing import Annotated, Any

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Path, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import case, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.assessment_runner import (
    AssessmentRunner,
    create_default_assessment_runner,
    recover_interrupted_assessments,
)
from app.config import get_settings
from app.database import SessionLocal, database_is_available, get_db
from app.execution_mode import ExecutionMode
from app.lab import (
    APPROVAL_LIFETIME,
    LAB_CONFIRMATION,
    REFUSAL_MESSAGES,
    LabApprovalError,
    LabAuthorizationRegistry,
    LabRefusal,
)
from app.models import (
    Assessment,
    TargetApplication,
    VulnerabilityFindingRecord,
    utc_now,
)
from app.reconnaissance.browser_transport import BrowserXssProbe
from app.reconnaissance.contracts import MAX_LAB_REQUESTS, ReconErrorCode
from app.reporting import (
    AssessmentInProgressError,
    AssessmentNotFoundError,
    ReportExporter,
    ReportPdfExporter,
    ReportingService,
    assess_cvss,
    classify_finding_status,
    describe_evidence,
    parse_and_validate_evidence,
    rule_to_severity,
)
from app.reporting.remediation import get_remediation_guidance
from app.schemas import (
    AssessmentRead,
    AssessmentReportRead,
    CvssScoreRead,
    DetectionRuleRead,
    FindingOverviewRead,
    FindingRead,
    LabApprovalCreate,
    LabApprovalRead,
    LocalLabRead,
    SimulationTargetRead,
    SystemInfoRead,
    TargetCreate,
    TargetRead,
)
from app.simulation import DEMO_SCENARIOS, SYNTHETIC_SCENARIOS
from app.url_privacy import mask_path, redact_url
from app.vulnerability_detection import DEFAULT_RULES, SIMULATION_RULES, RuleId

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


def _lab_refusal(reason: LabRefusal, status_code: int = 409) -> HTTPException:
    return HTTPException(
        status_code=status_code,
        detail={"code": reason.value, "message": REFUSAL_MESSAGES[reason]},
    )


def _lab_registry(runner: AssessmentRunner | None) -> LabAuthorizationRegistry | None:
    return getattr(runner, "lab_registry", None)


@contextmanager
def _stop_lab_on_signal(lab: LabAuthorizationRegistry | None) -> Iterator[None]:
    """Stop a lab run as soon as the server is asked to stop.

    uvicorn finishes running work before it calls the shutdown part of ``lifespan``,
    so without this a lab run would keep sending requests after Ctrl+C.
    """
    if lab is None or threading.current_thread() is not threading.main_thread():
        yield
        return
    previous = {}

    def handle(number: int, frame: Any) -> None:
        lab.stop()
        previous[number](number, frame)

    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        number = getattr(signal, name, None)
        handler = signal.getsignal(number) if number is not None else None
        # Without a handler to pass the signal on to, leave its default effect alone.
        if callable(handler):
            previous[number] = handler
            signal.signal(number, handle)
    try:
        yield
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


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
                simulation_mode=settings.simulation_mode,
                lab_target_origin=settings.lab_target_origin,
                lab_profile=settings.lab_profile,
            )
            if settings.lab_target_origin is not None:
                logger.warning(
                    "Local lab mode is enabled for one loopback address, with profile %s.",
                    settings.lab_profile,
                )
    lab = _lab_registry(getattr(app.state, "assessment_runner", None))
    with _stop_lab_on_signal(lab):
        yield
    if lab is not None:
        lab.revoke_all()


settings = get_settings()

app = FastAPI(title="Intelligent Web Security API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_allowed_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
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


_LOCAL_HOST_HEADER = re.compile(r"(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?")


async def require_local_operator(request: Request) -> None:
    """Refuse approvals that a website open in the user's browser could trigger.

    There is no login. A foreign page cannot send JSON without a CORS check, its
    Origin header gives it away, and a rebound name appears in the Host header.
    """
    origin = request.headers.get("origin")
    if not _LOCAL_HOST_HEADER.fullmatch(request.headers.get("host", "")) or (
        origin is not None and origin not in settings.cors_allowed_origins
    ):
        raise _lab_refusal(LabRefusal.NOT_LOCAL, 403)
    content_type = request.headers.get("content-type", "").partition(";")[0]
    if content_type.strip().lower() != "application/json":
        raise HTTPException(status_code=415, detail="Approvals must be sent as JSON")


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
    lab = _lab_registry(runner)
    lab_tests_sql_injection = lab is not None and lab.profile.sql_injection is not None
    return SystemInfoRead(
        environment=settings.environment,
        database_available=database_is_available(),
        execution_mode=ExecutionMode.SIMULATED.value,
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
            for rule in SIMULATION_RULES
            if simulation_mode
            or rule in DEFAULT_RULES
            or (lab_tests_sql_injection and rule.rule_id == RuleId.WEB_SQLI_001)
        ],
        simulation_targets=[
            SimulationTargetRead(url=s.url, description=s.description)
            for s in (*SYNTHETIC_SCENARIOS, *DEMO_SCENARIOS)
        ]
        if simulation_mode
        else [],
        local_lab=LocalLabRead(
            origin=lab.origin.url,
            application=lab.profile.application,
            profile=lab.profile.profile_id,
            requests=[request.description for request in lab.profile.requests],
            max_requests=MAX_LAB_REQUESTS,
            approval_seconds=int(APPROVAL_LIFETIME.total_seconds()),
            confirmation=LAB_CONFIRMATION,
        )
        if lab is not None
        else None,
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


@app.delete("/api/targets/{target_id}", status_code=204)
def delete_target(
    target_id: Annotated[int, Path(gt=0)], session: DbSession
) -> Response:
    target = session.get(TargetApplication, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")
    active = session.scalars(
        select(Assessment)
        .where(
            Assessment.target_application_id == target_id,
            Assessment.status.in_(("pending", "running")),
        )
        .limit(1)
    ).first()
    if active is not None:
        raise HTTPException(
            status_code=409,
            detail=(
                "This target has a pending or running assessment. Wait for it to finish or "
                "mark it as failed before deleting the target."
            ),
        )
    # Removes only this target and, by ORM cascade, its own assessments and their findings.
    session.delete(target)
    session.commit()
    return Response(status_code=204)


@app.post(
    "/api/targets/{target_id}/assessments",
    response_model=AssessmentRead,
    status_code=201,
)
def create_assessment(
    target_id: Annotated[int, Path(gt=0)],
    session: DbSession,
    _empty_body: EmptyBody,
    runner: RunnerDep = None,
) -> Assessment:
    target = session.get(TargetApplication, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")
    assessment = Assessment(target_application_id=target_id, status="pending")
    # The server decides the mode from its own setting; a client cannot choose it.
    lab = _lab_registry(runner)
    if lab is not None and lab.origin.is_target(target.base_url):
        assessment.execution_mode = ExecutionMode.LOCAL_LAB.value
        assessment.lab_profile = lab.profile.profile_id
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
        select(
            VulnerabilityFindingRecord, TargetApplication, Assessment.execution_mode
        )
        .join(Assessment, VulnerabilityFindingRecord.assessment_id == Assessment.id)
        .join(
            TargetApplication,
            Assessment.target_application_id == TargetApplication.id,
        )
        .order_by(VulnerabilityFindingRecord.id.desc())
    )

    def to_overview(
        finding: VulnerabilityFindingRecord,
        target: TargetApplication,
        execution_mode: str,
    ) -> FindingOverviewRead:
        classification = classify_finding_status(finding.status).value
        evidence = parse_and_validate_evidence(finding.evidence)
        assessed = assess_cvss(finding.rule_id, classification, evidence)
        return FindingOverviewRead(
            id=finding.id,
            assessment_id=finding.assessment_id,
            target_id=target.id,
            target_name=target.name,
            rule_id=finding.rule_id,
            title=finding.title,
            category=finding.category,
            classification=classification,
            severity=rule_to_severity(finding.rule_id).value,
            confidence=finding.confidence,
            affected_component=redact_url(finding.affected_component),
            target_path=mask_path(finding.target_path),
            created_at=finding.created_at,
            execution_mode=execution_mode,
            evidence_summary=describe_evidence(evidence),
            remediation_title=get_remediation_guidance(
                finding.remediation_reference, finding.rule_id
            ).title,
            cvss=CvssScoreRead.model_validate(assessed.score) if assessed.score else None,
            cvss_note=assessed.note,
        )

    return [to_overview(*row) for row in session.execute(statement)]


@app.get("/api/assessments/{assessment_id}", response_model=AssessmentRead)
def get_assessment(
    assessment_id: Annotated[int, Path(gt=0)], session: DbSession
) -> Assessment:
    assessment = session.get(Assessment, assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return assessment


@app.delete("/api/assessments/{assessment_id}", status_code=204)
def delete_assessment(
    assessment_id: Annotated[int, Path(gt=0)], session: DbSession
) -> Response:
    assessment = session.get(Assessment, assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    if assessment.status in ("pending", "running"):
        raise HTTPException(
            status_code=409,
            detail=(
                "This assessment is pending or running. Wait for it to finish or mark it as "
                "failed before deleting it."
            ),
        )
    # Removes this assessment and, by ORM cascade, its own findings; its report is built
    # on demand, so nothing else is stored to clean up.
    session.delete(assessment)
    session.commit()
    return Response(status_code=204)


def transition_assessment(
    assessment_id: int,
    expected_status: str,
    next_status: str,
    timestamp_field: str,
    conflict_detail: str,
    session: Session,
    extra_values: dict[str, Any] | None = None,
) -> Assessment:
    result = session.execute(
        update(Assessment)
        .where(
            Assessment.id == assessment_id,
            Assessment.status == expected_status,
        )
        .values(
            status=next_status,
            **{timestamp_field: utc_now()},
            **(extra_values or {}),
        )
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
    "/api/assessments/{assessment_id}/lab-approval",
    response_model=LabApprovalRead,
    status_code=201,
    dependencies=[Depends(require_local_operator)],
)
def approve_lab_assessment(
    assessment_id: Annotated[int, Path(gt=0)],
    payload: LabApprovalCreate,
    session: DbSession,
    runner: RunnerDep = None,
) -> LabApprovalRead:
    """Approve one pending local lab assessment for the next few minutes."""
    lab = _lab_registry(runner)
    if lab is None:
        raise _lab_refusal(LabRefusal.NOT_CONFIGURED)
    if session.get(Assessment, assessment_id) is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    if payload.origin != lab.origin.url:
        raise _lab_refusal(LabRefusal.ADDRESS_MISMATCH)
    try:
        approval = lab.approve(assessment_id)
    except LabApprovalError as exc:
        raise _lab_refusal(exc.reason) from None
    return LabApprovalRead(
        assessment_id=assessment_id,
        origin=lab.origin.url,
        application=lab.profile.application,
        max_requests=MAX_LAB_REQUESTS,
        expires_at=approval.expires_at,
    )


def _is_lab_assessment(session: Session, assessment_id: int) -> bool:
    mode = session.scalar(
        select(Assessment.execution_mode).where(Assessment.id == assessment_id)
    )
    return mode is not None and mode != ExecutionMode.SIMULATED


def _start_lab_assessment(
    session: Session, assessment_id: int, runner: AssessmentRunner | None
) -> Assessment:
    """Use up the approval, then start. Without one the assessment stays pending."""
    lab = _lab_registry(runner)
    if lab is None:
        raise _lab_refusal(LabRefusal.NOT_CONFIGURED)
    status = session.scalar(
        select(Assessment.status).where(Assessment.id == assessment_id)
    )
    if status != "pending":
        raise _lab_refusal(LabRefusal.APPROVAL_USED)
    # The browser profile needs an optional runtime. Check it before consuming the
    # one-use approval, so an absent browser refuses cleanly and the approval survives
    # for a later retry instead of being spent on a run that cannot observe anything.
    if lab.profile.browser_xss is not None and not BrowserXssProbe.is_available():
        raise _lab_refusal(LabRefusal.BROWSER_UNAVAILABLE)
    try:
        lab.consume(assessment_id)
    except LabApprovalError as exc:
        raise _lab_refusal(exc.reason) from None
    try:
        return transition_assessment(
            assessment_id=assessment_id,
            expected_status="pending",
            next_status="running",
            timestamp_field="started_at",
            conflict_detail="Assessment cannot be started from its current state",
            session=session,
        )
    except Exception:
        lab.revoke(assessment_id)
        raise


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
    if _is_lab_assessment(session, assessment_id):
        assessment = _start_lab_assessment(session, assessment_id, runner)
        background_tasks.add_task(runner.run_assessment, assessment_id)
        return assessment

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
    if _is_lab_assessment(session, assessment_id):
        # Only the run itself knows whether the checks were really made.
        raise HTTPException(
            status_code=409, detail="A local lab assessment cannot be completed by hand"
        )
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
    runner: RunnerDep = None,
) -> Assessment:
    assessment = transition_assessment(
        assessment_id=assessment_id,
        expected_status="running",
        next_status="failed",
        timestamp_field="completed_at",
        conflict_detail="Assessment cannot be failed from its current state",
        session=session,
        # A stopped lab run says so. Simulated assessments stay as they were.
        extra_values={
            "error_code": case(
                (
                    Assessment.execution_mode == ExecutionMode.LOCAL_LAB.value,
                    ReconErrorCode.CANCELLED.value,
                ),
                else_=Assessment.error_code,
            )
        },
    )
    lab = _lab_registry(runner)
    if lab is not None:
        lab.revoke(assessment_id)
    return assessment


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
    if fmt not in ("markdown", "json", "pdf"):
        raise HTTPException(
            status_code=422,
            detail="Unsupported export format. Supported formats are: 'markdown', 'json', 'pdf'.",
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
        content: str | bytes = ReportExporter.export_markdown(report)
        media_type = "text/markdown; charset=utf-8"
        filename = f"security_report_assessment_{assessment_id}_{now_str}.md"
    elif fmt == "pdf":
        content = ReportPdfExporter.export_pdf(report)
        media_type = "application/pdf"
        filename = f"security_report_assessment_{assessment_id}_{now_str}.pdf"
    else:
        content = ReportExporter.export_json(report)
        media_type = "application/json; charset=utf-8"
        filename = f"security_report_assessment_{assessment_id}_{now_str}.json"

    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
    }
    return Response(content=content, media_type=media_type, headers=headers)
