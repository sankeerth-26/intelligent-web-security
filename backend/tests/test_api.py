from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.database import Base, enable_sqlite_foreign_keys, get_db
from app.main import app
from app.models import Assessment, TargetApplication


@pytest.fixture
def client(tmp_path) -> Iterator[TestClient]:
    database_path = tmp_path / "api-test.sqlite"
    test_engine = create_engine(
        f"sqlite:///{database_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    event.listen(test_engine, "connect", enable_sqlite_foreign_keys)
    Base.metadata.create_all(test_engine)
    TestSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)

    def override_get_db() -> Iterator[Session]:
        with TestSession() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    test_engine.dispose()


def create_target(client: TestClient, name: str = "Example") -> dict:
    response = client.post(
        "/api/targets",
        json={"name": name, "base_url": "  https://example.com/path  "},
    )
    assert response.status_code == 201
    return response.json()


def test_create_target_trims_fields_and_serializes_utc(client: TestClient) -> None:
    response = client.post(
        "/api/targets",
        json={"name": "  Example  ", "base_url": "  https://example.com/path  "},
    )

    assert response.status_code == 201
    assert response.json()["name"] == "Example"
    assert response.json()["base_url"] == "https://example.com/path"
    assert response.json()["created_at"].endswith("Z")


@pytest.mark.parametrize(
    "payload",
    [
        {"name": "", "base_url": "https://example.com"},
        {"name": "   ", "base_url": "https://example.com"},
        {"name": "Example", "base_url": "not a URL"},
        {"name": "Example", "base_url": "ftp://example.com"},
        {"name": "x" * 161, "base_url": "https://example.com"},
        {"name": "Example", "base_url": "https://" + "a" * 2040 + ".com"},
    ],
)
def test_invalid_target_data_is_rejected(client: TestClient, payload: dict) -> None:
    assert client.post("/api/targets", json=payload).status_code == 422


def test_list_and_retrieve_targets(client: TestClient) -> None:
    target = create_target(client)

    listed = client.get("/api/targets")
    retrieved = client.get(f"/api/targets/{target['id']}")

    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()] == [target["id"]]
    assert retrieved.status_code == 200
    assert retrieved.json() == target


def test_missing_target_returns_404(client: TestClient) -> None:
    response = client.get("/api/targets/999")

    assert response.status_code == 404
    assert response.json() == {"detail": "Target not found"}


def test_assessment_creation_defaults_and_retrieval(client: TestClient) -> None:
    target = create_target(client)

    created = client.post(f"/api/targets/{target['id']}/assessments")
    assert created.status_code == 201
    assessment = created.json()
    assert assessment["target_application_id"] == target["id"]
    assert assessment["status"] == "pending"
    assert assessment["started_at"] is None
    assert assessment["completed_at"] is None
    assert assessment["created_at"].endswith("Z")

    retrieved = client.get(f"/api/assessments/{assessment['id']}")
    assert retrieved.status_code == 200
    assert retrieved.json() == assessment


def test_assessment_creation_requires_empty_body(client: TestClient) -> None:
    target = create_target(client)

    for body in (
        {"status": "running"},
        {"status": "pending"},
        {"created_at": "2025-01-01T00:00:00Z"},
    ):
        response = client.post(
            f"/api/targets/{target['id']}/assessments", json=body
        )
        assert response.status_code == 422


def test_assessment_target_missing_returns_404(client: TestClient) -> None:
    response = client.post("/api/targets/999/assessments")

    assert response.status_code == 404
    assert response.json() == {"detail": "Target not found"}


def test_list_assessments_for_target(client: TestClient) -> None:
    target = create_target(client)
    other_target = create_target(client, "Other")
    first = client.post(f"/api/targets/{target['id']}/assessments").json()
    second = client.post(f"/api/targets/{target['id']}/assessments").json()
    client.post(f"/api/targets/{other_target['id']}/assessments")

    response = client.get(f"/api/targets/{target['id']}/assessments")

    assert response.status_code == 200
    assert [item["id"] for item in response.json()] == [first["id"], second["id"]]


def test_missing_assessment_returns_404(client: TestClient) -> None:
    response = client.get("/api/assessments/999")

    assert response.status_code == 404
    assert response.json() == {"detail": "Assessment not found"}


def test_records_persist_across_sessions(client: TestClient) -> None:
    target = create_target(client)
    assessment = client.post(
        f"/api/targets/{target['id']}/assessments"
    ).json()

    assert client.get(f"/api/targets/{target['id']}").json()["id"] == target["id"]
    assert client.get(f"/api/assessments/{assessment['id']}").json()["id"] == assessment[
        "id"
    ]


def test_sqlite_foreign_key_enforcement(tmp_path) -> None:
    test_engine = create_engine(
        f"sqlite:///{(tmp_path / 'foreign-key-test.sqlite').as_posix()}"
    )
    event.listen(test_engine, "connect", enable_sqlite_foreign_keys)
    Base.metadata.create_all(test_engine)
    TestSession = sessionmaker(bind=test_engine)

    with TestSession() as session:
        session.add(Assessment(target_application_id=999_999, status="pending"))
        with pytest.raises(IntegrityError):
            session.commit()

    test_engine.dispose()
