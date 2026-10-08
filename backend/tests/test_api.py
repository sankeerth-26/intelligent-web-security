from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor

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


def create_assessment(client: TestClient) -> dict:
    target = create_target(client)
    response = client.post(f"/api/targets/{target['id']}/assessments")
    assert response.status_code == 201
    return response.json()


def test_start_assessment_sets_server_timestamp_and_preserves_created_at(
    client: TestClient,
) -> None:
    assessment = create_assessment(client)

    response = client.post(f"/api/assessments/{assessment['id']}/start")

    assert response.status_code == 200
    started = response.json()
    assert started["status"] == "running"
    assert started["created_at"] == assessment["created_at"]
    assert started["started_at"].endswith("Z")
    assert started["completed_at"] is None


@pytest.mark.parametrize("terminal_status", ["completed", "failed"])
def test_running_assessment_can_complete_or_fail(
    client: TestClient, terminal_status: str
) -> None:
    assessment = create_assessment(client)
    started = client.post(f"/api/assessments/{assessment['id']}/start").json()

    action = "complete" if terminal_status == "completed" else "fail"
    response = client.post(f"/api/assessments/{assessment['id']}/{action}")

    assert response.status_code == 200
    terminal = response.json()
    assert terminal["status"] == terminal_status
    assert terminal["created_at"] == assessment["created_at"]
    assert terminal["started_at"] == started["started_at"]
    assert terminal["completed_at"].endswith("Z")
    assert client.get(f"/api/assessments/{assessment['id']}").json() == terminal


def transition_to_state(client: TestClient, status: str) -> dict:
    assessment = create_assessment(client)
    if status == "pending":
        return assessment

    start = client.post(f"/api/assessments/{assessment['id']}/start")
    assert start.status_code == 200
    if status == "running":
        return start.json()

    action = "complete" if status == "completed" else "fail"
    terminal = client.post(f"/api/assessments/{assessment['id']}/{action}")
    assert terminal.status_code == 200
    return terminal.json()


@pytest.mark.parametrize(
    ("current_status", "action"),
    [
        ("pending", "complete"),
        ("pending", "fail"),
        ("running", "start"),
        ("completed", "start"),
        ("completed", "fail"),
        ("failed", "start"),
        ("failed", "complete"),
    ],
)
def test_invalid_assessment_transitions_return_conflict(
    client: TestClient, current_status: str, action: str
) -> None:
    assessment = transition_to_state(client, current_status)

    response = client.post(f"/api/assessments/{assessment['id']}/{action}")

    assert response.status_code == 409
    assert response.json()["detail"].startswith("Assessment cannot be")


@pytest.mark.parametrize("action", ["start", "complete", "fail"])
def test_lifecycle_timestamps_and_status_cannot_be_submitted(
    client: TestClient, action: str
) -> None:
    assessment = transition_to_state(
        client, "pending" if action == "start" else "running"
    )

    response = client.post(
        f"/api/assessments/{assessment['id']}/{action}",
        json={"status": "completed", "started_at": "2025-01-01T00:00:00Z"},
    )

    assert response.status_code == 422


@pytest.mark.parametrize("action", ["start", "complete", "fail"])
def test_missing_assessment_lifecycle_returns_404(
    client: TestClient, action: str
) -> None:
    response = client.post(f"/api/assessments/999/{action}")

    assert response.status_code == 404
    assert response.json() == {"detail": "Assessment not found"}


def test_lifecycle_transition_persists(client: TestClient) -> None:
    assessment = create_assessment(client)
    response = client.post(f"/api/assessments/{assessment['id']}/start")

    assert response.status_code == 200
    persisted = client.get(f"/api/assessments/{assessment['id']}").json()
    assert persisted == response.json()


def test_concurrent_start_only_transitions_assessment_once(client: TestClient) -> None:
    assessment = create_assessment(client)
    url = f"/api/assessments/{assessment['id']}/start"

    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(executor.map(lambda _: client.post(url), range(2)))

    assert sorted(response.status_code for response in responses) == [200, 409]
    started = client.get(f"/api/assessments/{assessment['id']}").json()
    assert started["status"] == "running"
    assert started["started_at"].endswith("Z")
