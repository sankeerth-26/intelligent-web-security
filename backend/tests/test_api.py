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


def _complete_assessment(client: TestClient) -> int:
    assessment = create_assessment(client)
    aid = assessment["id"]
    client.post(f"/api/assessments/{aid}/start")
    client.post(f"/api/assessments/{aid}/complete")
    return aid


def test_report_export_supports_pdf_with_correct_headers(client: TestClient) -> None:
    aid = _complete_assessment(client)
    response = client.get(f"/api/assessments/{aid}/report/export?format=pdf")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content[:4] == b"%PDF"
    assert ".pdf" in response.headers.get("content-disposition", "")
    # The text exports still work and are unchanged in kind.
    assert client.get(f"/api/assessments/{aid}/report/export?format=json").status_code == 200
    assert client.get(f"/api/assessments/{aid}/report/export?format=markdown").status_code == 200


def test_report_export_rejects_unknown_format(client: TestClient) -> None:
    aid = _complete_assessment(client)
    response = client.get(f"/api/assessments/{aid}/report/export?format=xml")
    assert response.status_code == 422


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
    assert terminal["error_code"] is None  # Only a lab run records "cancelled".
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


# --- credentials in target URLs --------------------------------------------------

CREDENTIAL_URLS = [
    "https://alice:hunter2@example.com/",
    "http://hunter2@example.com/",
    "https://@example.com/",
    "https://:hunter2@example.com/",
    "https://al%40ice:hunter2@example.com/",
    "https://a@b:hunter2@example.com/",
    "HTTPS://alice:hunter2@example.com/",
    r"https:\\alice:hunter2@example.com/",
    "https:/alice:hunter2@example.com/",
    "https:alice:hunter2@example.com/",
    "https://alice:hun\tter2@example.com/",
    "ftp://alice:hunter2@example.com/",
]


@pytest.mark.parametrize("url", CREDENTIAL_URLS)
def test_credentials_in_a_target_url_are_rejected_without_an_echo(
    client: TestClient, caplog, url: str
) -> None:
    caplog.set_level("DEBUG")
    response = client.post("/api/targets", json={"name": "T", "base_url": url})
    assert response.status_code == 422
    assert "hunter2" not in response.text
    assert "alice" not in response.text
    assert "hunter2" not in caplog.text
    assert [error["loc"] for error in response.json()["detail"]] == [["body", "base_url"]]
    assert client.get("/api/targets").json() == []


def test_credential_rejection_says_what_to_change(client: TestClient) -> None:
    response = client.post(
        "/api/targets", json={"name": "T", "base_url": CREDENTIAL_URLS[0]}
    )
    assert "username or password" in response.json()["detail"][0]["msg"]


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/@team",
        "https://example.com/a/b@c",
        "https://example.com?mail=a@b.test",
        "https://example.com/#a@b",
        "https://example.com:8443/path",
    ],
)
def test_at_sign_outside_the_authority_is_accepted(client: TestClient, url: str) -> None:
    response = client.post("/api/targets", json={"name": "T", "base_url": url})
    assert response.status_code == 201
    assert "[redacted]@" not in response.json()["base_url"]
    with next(app.dependency_overrides[get_db]()) as session:
        assert session.get(TargetApplication, response.json()["id"]).base_url == url


def test_targets_cannot_be_updated(client: TestClient) -> None:
    """There is no update route. A new one needs the same credential check."""
    target = create_target(client)
    for method in ("put", "patch", "post"):
        response = getattr(client, method)(
            f"/api/targets/{target['id']}", json={"base_url": CREDENTIAL_URLS[0]}
        )
        assert response.status_code == 405
    routes = {
        (route.path, method)
        for route in app.routes
        if route.path.startswith("/api/targets")
        for method in getattr(route, "methods", ())
    }
    assert {r for r in routes if r[1] in {"PUT", "PATCH", "POST"}} == {
        ("/api/targets", "POST"),
        ("/api/targets/{target_id}/assessments", "POST"),
    }


@pytest.mark.parametrize("url", [u for u in CREDENTIAL_URLS if "hunter2" in u])
def test_previously_stored_credentials_are_never_shown(
    client: TestClient, url: str
) -> None:
    with next(app.dependency_overrides[get_db]()) as session:
        target = TargetApplication(name="Old", base_url=url)
        session.add(target)
        session.flush()
        row = Assessment(target_application_id=target.id, status="failed")
        session.add(row)
        session.commit()
        target_id, assessment_id = target.id, row.id

    report = f"/api/assessments/{assessment_id}/report"
    replies = [
        client.get(path).text
        for path in (
            "/api/targets",
            f"/api/targets/{target_id}",
            report,
            report + "/export?format=json",
            report + "/export?format=markdown",
        )
    ]
    for text in replies:
        assert "hunter2" not in text and "ter2" not in text
        assert "example.com" in text
    assert "[redacted]@example.com" in replies[0]
    with next(app.dependency_overrides[get_db]()) as session:
        assert session.get(TargetApplication, target_id).base_url == url


def test_database_errors_do_not_contain_values() -> None:
    from app.database import engine as application_engine

    assert application_engine.hide_parameters is True
