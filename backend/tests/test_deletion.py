"""Deletion endpoints: assessment and target deletion, cascade and safeguards.

These are integration tests over the real FastAPI app and a SQLite engine with
foreign keys enabled, so they exercise both the ORM cascade and the DB behaviour.
"""

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, func, select
from sqlalchemy.orm import Session, sessionmaker

from app.database import Base, enable_sqlite_foreign_keys, get_db
from app.main import app
from app.models import Assessment, TargetApplication, VulnerabilityFindingRecord


@pytest.fixture
def ctx(tmp_path) -> Iterator[tuple[TestClient, sessionmaker]]:
    database_path = tmp_path / "deletion-test.sqlite"
    engine = create_engine(
        f"sqlite:///{database_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    event.listen(engine, "connect", enable_sqlite_foreign_keys)
    Base.metadata.create_all(engine)
    TestSession = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def override_get_db() -> Iterator[Session]:
        with TestSession() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client, TestSession
    app.dependency_overrides.clear()
    engine.dispose()


def _finding(assessment_id: int, finding_id: str, path: str = "/") -> VulnerabilityFindingRecord:
    return VulnerabilityFindingRecord(
        assessment_id=assessment_id,
        finding_id=finding_id,
        rule_id="WEB-HEADER-002",
        target_path=path,
        affected_component="https://example.com/",
        status="confirmed",
        confidence="high",
        title="Finding",
        category="header_security",
        remediation_reference="set-csp",
    )


def _seed(
    TestSession: sessionmaker,
    *,
    status: str = "completed",
    findings: int = 2,
) -> tuple[int, int, list[int]]:
    """Create one target with one assessment and some findings. Returns their ids."""
    with TestSession() as session:
        target = TargetApplication(name="T", base_url="https://example.com/")
        session.add(target)
        session.flush()
        assessment = Assessment(target_application_id=target.id, status=status)
        session.add(assessment)
        session.flush()
        records = [_finding(assessment.id, f"F{i}", f"/p{i}") for i in range(findings)]
        session.add_all(records)
        session.commit()
        return target.id, assessment.id, [r.id for r in records]


def _counts(TestSession: sessionmaker) -> tuple[int, int, int]:
    with TestSession() as session:
        return (
            session.scalar(select(func.count()).select_from(TargetApplication)),
            session.scalar(select(func.count()).select_from(Assessment)),
            session.scalar(select(func.count()).select_from(VulnerabilityFindingRecord)),
        )


def test_delete_assessment_removes_its_findings_only(ctx) -> None:
    client, TestSession = ctx
    _, keep_assessment, keep_findings = _seed(TestSession, findings=1)
    _, drop_assessment, _ = _seed(TestSession, findings=2)

    response = client.delete(f"/api/assessments/{drop_assessment}")

    assert response.status_code == 204
    targets, assessments, findings = _counts(TestSession)
    assert (targets, assessments, findings) == (2, 1, 1)
    # The unrelated assessment and its finding are untouched.
    with TestSession() as session:
        assert session.get(Assessment, keep_assessment) is not None
        assert session.get(VulnerabilityFindingRecord, keep_findings[0]) is not None


def test_delete_target_cascades_assessments_and_findings_atomically(ctx) -> None:
    client, TestSession = ctx
    keep_target, keep_assessment, keep_findings = _seed(TestSession, findings=1)
    drop_target, drop_assessment, drop_findings = _seed(TestSession, findings=2)

    response = client.delete(f"/api/targets/{drop_target}")

    assert response.status_code == 204
    targets, assessments, findings = _counts(TestSession)
    assert (targets, assessments, findings) == (1, 1, 1)
    with TestSession() as session:
        assert session.get(TargetApplication, drop_target) is None
        assert session.get(Assessment, drop_assessment) is None
        for fid in drop_findings:
            assert session.get(VulnerabilityFindingRecord, fid) is None
        # The unrelated target, assessment and finding remain.
        assert session.get(TargetApplication, keep_target) is not None
        assert session.get(Assessment, keep_assessment) is not None
        assert session.get(VulnerabilityFindingRecord, keep_findings[0]) is not None


def test_delete_missing_records_return_404(ctx) -> None:
    client, _ = ctx
    assert client.delete("/api/assessments/9999").status_code == 404
    assert client.delete("/api/targets/9999").status_code == 404


@pytest.mark.parametrize("status", ["pending", "running"])
def test_delete_assessment_rejected_while_active(ctx, status: str) -> None:
    client, TestSession = ctx
    _, assessment_id, _ = _seed(TestSession, status=status, findings=1)

    response = client.delete(f"/api/assessments/{assessment_id}")

    assert response.status_code == 409
    assert _counts(TestSession) == (1, 1, 1)


@pytest.mark.parametrize("status", ["pending", "running"])
def test_delete_target_rejected_when_dependent_active(ctx, status: str) -> None:
    client, TestSession = ctx
    target_id, _, _ = _seed(TestSession, status=status, findings=1)

    response = client.delete(f"/api/targets/{target_id}")

    assert response.status_code == 409
    assert _counts(TestSession) == (1, 1, 1)


@pytest.mark.parametrize("path", ["/api/assessments/1", "/api/targets/1"])
def test_cors_preflight_allows_delete_from_the_dashboard(ctx, path: str) -> None:
    """A browser sends an OPTIONS preflight before a cross-origin DELETE; it must be allowed.

    This is the regression for the dashboard bug where DELETE was missing from the CORS
    allow-methods, so the preflight was rejected and the deletion never reached the server.
    """
    client, _ = ctx
    response = client.options(
        path,
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "DELETE",
        },
    )
    assert response.status_code == 200
    assert "DELETE" in response.headers.get("access-control-allow-methods", "")
