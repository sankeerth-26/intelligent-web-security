"""Secrets in target URLs must not reach API replies, reports, exports or logs."""

from __future__ import annotations

import logging

import pytest
from sqlalchemy import event

from app.models import TargetApplication
from app.url_privacy import mask_path, mask_url, redact_url
from app.vulnerability_detection import normalize_affected_component
from test_assessment_reliability import (  # noqa: F401 (pytest fixtures)
    api,
    no_network,
    sessions,
)

SECRET = "s3cret"
SECRET_QUERIES = [
    "token=s3cret",
    "TOKEN=s3cret",
    "Password=s3cret",
    "client_secret=s3cret",
    "api_key=s3cret",
    "API-Key=s3cret",
    "apiKey=s3cret",
    "X-Amz-Signature=s3cret",
    "unknown_name=s3cret",
    "%74oken=s3cret",
    "%2574oken=s3cret",
    "pass%77ord=s3cret",
    "to\tken=s3cret",
    "token%3Ds3cret",
    "token%253Ds3cret",
    "token=a%26b%3Ds3cret",
    "a[token]=s3cret",
    "page=2&token=s3cret",
    "page=2;token=s3cret",
    "token=x=s3cret",
    "token=?s3cret",
    "s3cret",
    "s3cret==",
    "s3cret=",
    "next=https://alice:s3cret@other.test/",
]


OUTPUT_PATHS = (
    "/api/targets",
    "/api/targets/{target}",
    "/api/targets/{target}/assessments",
    "/api/assessments",
    "/api/assessments/{run}",
    "/api/assessments/{run}/findings",
    "/api/findings",
    "/api/assessments/{run}/report",
    "/api/assessments/{run}/report/export?format=json",
    "/api/assessments/{run}/report/export?format=markdown",
)


def run_stored_target(api, url: str) -> tuple[int, list[str]]:
    """Assess a target that was saved before new URLs were checked."""
    api.use_runner(simulation_mode=True)
    with api.sessions() as session:
        target = TargetApplication(name="Old", base_url=url)
        session.add(target)
        session.commit()
        target_id = target.id
    run = api.client.post(f"/api/targets/{target_id}/assessments")
    run_id = run.json()["id"]
    started = api.client.post(f"/api/assessments/{run_id}/start")
    return target_id, [run.text, started.text] + [
        api.client.get(path.format(target=target_id, run=run_id)).text
        for path in OUTPUT_PATHS
    ]


@pytest.mark.parametrize("query", SECRET_QUERIES)
def test_stored_query_values_stay_hidden(api, caplog, query):
    caplog.set_level(logging.DEBUG)
    url = f"https://alice:s3cret@missing-headers.test/shop?{query}#s3cret"
    for stored in (url, url.replace("alice:s3cret@", "")):
        target_id, replies = run_stored_target(api, stored)
        for text in [*replies, caplog.text]:
            assert SECRET not in text and "alice" not in text
        assert "missing-headers.test/shop?" in replies[2]
        # The stored record is left as it was.
        with api.sessions() as session:
            assert session.get(TargetApplication, target_id).base_url == stored


@pytest.mark.parametrize(
    "path",
    ["/shop;token=s3cret", "/shop/token=s3cret/s3cret", "/shop;TOKEN%3Ds3cret"],
)
def test_stored_path_values_stay_hidden_in_findings_and_reports(api, path):
    _, replies = run_stored_target(api, f"https://missing-headers.test{path}")
    assert '"status":"completed"' in replies[6]
    assert "/shop" in replies[7] and "/shop" in replies[8]
    assert all(SECRET not in text for text in replies)


# --- new targets -------------------------------------------------------------------

REJECTED = [
    "?token=s3cret",
    "?TOKEN=s3cret",
    "?access_token=s3cret",
    "?accessToken=s3cret",
    "?refresh-token=s3cret",
    "?Password=s3cret",
    "?user_passwd=s3cret",
    "?pwd=s3cret",
    "?pass=s3cret",
    "?client_secret=s3cret",
    "?api_key=s3cret",
    "?API-Key=s3cret",
    "?apiKey=s3cret",
    "?x.api.key=s3cret",
    "?key=s3cret",
    "?Authorization=s3cret",
    "?auth=s3cret",
    "?signature=s3cret",
    "?sig=s3cret",
    "?X-Amz-Signature=s3cret",
    "?X-Goog-Credential=s3cret",
    "?PHPSESSID=s3cret",
    # Encoded names, once and more often
    "?%74oken=s3cret",
    "?%2574oken=s3cret",
    "?%252574oken=s3cret",
    "?pass%77ord=s3cret",
    "?to%00ken=s3cret",
    "?to%20ken=s3cret",
    "?to+ken=s3cret",
    "?api%5Fkey=s3cret",
    "?%EF%BD%94oken=s3cret",
    "?" + "%25" * 9 + "74oken=s3cret",
    # Other separators and positions
    "?page=2&token=s3cret",
    "?page=2;token=s3cret",
    "?page=2&amp;token=s3cret",
    "?page=2,token=s3cret",
    "?page=2|token=s3cret",
    "?page=2%26token%3Ds3cret",
    "?page=2?token=s3cret",
    "?token%3Ds3cret",
    "?token:s3cret",
    "?token/=s3cret",
    "?token?=s3cret",
    "?token%3F%2F;=s3cret",
    "?token/x=s3cret",
    "?token%26x=s3cret",
    "?a[token]=s3cret",
    "?token[]=s3cret",
    "?token==s3cret",
    '?data={%22token%22:%22s3cret%22}',
    "?next=/login?token=s3cret",
    "?next=https%3A%2F%2Fb.test%2F%3Ftoken%3Ds3cret",
    "?next=https://alice:s3cret@b.test/",
    "?next=https%3A%2F%2Falice%3As3cret%40b.test",
    "#access_token=s3cret",
    "#/view?token=s3cret",
    "/a;token=s3cret",
    "/a/token=s3cret",
    "/a%3Ftoken=s3cret",
    "/go/https://alice:s3cret@b.test/",
    # Secrets under a neutral name
    "?x=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzM2NyZXQifQ.s3cret",
    "?x=Bearer%20s3crets3crets3cret",
    # Characters that parsers treat in different ways
    "?to\tken=s3cret",
    "?a=1 token=s3cret",
    "\\a?b=s3cret",
]


def database_bytes(directory) -> bytes:
    files = [path for path in directory.rglob("*") if path.is_file()]
    assert any(path.name == "reliability.db" for path in files)
    return b"".join(path.read_bytes() for path in files)


@pytest.mark.parametrize("rest", REJECTED)
def test_secrets_never_reach_the_database(api, caplog, tmp_path, rest):
    caplog.set_level(logging.DEBUG)
    statements: list[str] = []
    engine = api.sessions.kw["bind"]
    event.listen(
        engine,
        "before_cursor_execute",
        lambda _c, _cur, sql, values, *_: statements.append(f"{sql} {values}"),
    )
    url = f"https://site.test{rest}"
    reply = api.client.post("/api/targets", json={"name": "T", "base_url": url})
    assert reply.status_code == 422
    (detail,) = reply.json()["detail"]
    assert detail["loc"] == ["body", "base_url"] and "must not contain" in detail["msg"]
    assert SECRET not in reply.text and SECRET not in caplog.text
    assert not [item for item in statements if "INSERT" in item]
    assert SECRET.encode() not in database_bytes(tmp_path)
    assert api.client.get("/api/targets").json() == []


def test_the_database_check_would_find_a_stored_value(api, tmp_path):
    body = {"name": "T", "base_url": "https://site.test/?ref=s3cret"}
    assert api.client.post("/api/targets", json=body).status_code == 201
    assert SECRET.encode() in database_bytes(tmp_path)


def test_a_url_with_a_secret_is_rejected_as_a_name(api, tmp_path):
    for name in ("https://alice:s3cret@b.test/", "Shop https://b.test/?token=s3cret"):
        body = {"name": name, "base_url": "https://site.test/"}
        reply = api.client.post("/api/targets", json=body)
        assert reply.status_code == 422 and SECRET not in reply.text
    assert SECRET.encode() not in database_bytes(tmp_path)
    body = {"name": "Token shop", "base_url": "https://site.test/"}
    assert api.client.post("/api/targets", json=body).status_code == 201


@pytest.mark.parametrize(
    "rest",
    [
        "/?page=2&sort=name&lang=en",
        "/?sort_key=name&author=kim&design=a&assignee=b",
        "/?keyword=blue+kettle&monkey=1&passenger=2&compass=n",
        "/?q=basic+knitting",
        "/?mail=a@b.test",
        "/?next=https%3A%2F%2Fb.test%2Fhome",
        "/?from=2026-01-01T10:00:00",
        "/?wsdl",
        "/@team/items/7",
        "/tokens/list",
        "/tokens/list?page=2",
        "/?next=/tokens/list?page=2",
        "/#section-2",
    ],
)
def test_ordinary_urls_are_stored_unchanged(api, rest):
    url = f"https://site.test{rest}"
    reply = api.client.post("/api/targets", json={"name": "T", "base_url": url})
    assert reply.status_code == 201
    with api.sessions() as session:
        assert session.get(TargetApplication, reply.json()["id"]).base_url == url


@pytest.mark.parametrize(
    "url",
    [
        "ftp://site.test/?token=s3cret",
        "https://?token=s3cret",
        "https://alice:s3cret@site.test/?token=s3cret",
        "https://site.test:99999/?token=s3cret",
        "https://site.test/?token=s3cret" + "x" * 2048,
    ],
)
def test_rejected_urls_are_not_repeated(api, caplog, url):
    caplog.set_level(logging.DEBUG)
    reply = api.client.post("/api/targets", json={"name": "T", "base_url": url})
    assert reply.status_code == 422
    assert SECRET not in reply.text and SECRET not in caplog.text


@pytest.mark.parametrize(
    ("url", "shown", "reported"),
    [
        ("https://a.test/p", "https://a.test/p", "https://a.test/p"),
        ("https://a.test:8443", "https://a.test:8443", "https://a.test:8443"),
        ("https://a.test/@team/b@c", "https://a.test/@team/b@c", "https://a.test/@team/b@c"),
        (
            "https://a.test/p?page=2&token=x#frag",
            "https://a.test/p?page=[redacted]&token=[redacted]#[redacted]",
            "https://a.test/p?page=[redacted]&token=[redacted]",
        ),
        (
            "https://u:p@a.test/?k=v",
            "https://[redacted]@a.test/?k=[redacted]",
            "https://a.test/?k=[redacted]",
        ),
        ("https://a.test?abc", "https://a.test?[redacted]", "https://a.test?[redacted]"),
        ("https://a.test/?", "https://a.test/", "https://a.test/"),
    ],
)
def test_useful_parts_of_a_url_stay_visible(url, shown, reported):
    assert mask_url(url) == shown == mask_url(shown)
    assert redact_url(url) == reported == redact_url(reported)


@pytest.mark.parametrize(
    "url",
    [
        "\x01https://alice:s3cret@a.test/",
        "\x00\x1f https://alice:s3cret@a.test/",
        "\x01HTTPS:///]\n@http:",
    ],
)
def test_control_characters_do_not_hide_credentials(api, url):
    assert "alice" not in mask_url(url) and SECRET not in redact_url(url)
    reply = api.client.post("/api/targets", json={"name": "T", "base_url": url})
    assert reply.status_code == 422


def test_credentials_of_a_url_inside_a_path_are_hidden():
    for path in (
        "/go/https://alice:s3cret@b.test/x",
        "/go/https%3A%2F%2Falice%3As3cret%40b.test",
        "/go/https:%252F%252Falice:s3cret%2540b.test",
    ):
        assert mask_path(path).startswith("/go/")
        assert SECRET not in mask_path(path) and "alice" not in mask_path(path)


def test_at_sign_in_a_path_does_not_change_the_affected_host():
    assert normalize_affected_component("https://a.test/@team") == "https://a.test/@team"
    assert normalize_affected_component("https://u:p@a.test/x") == "https://a.test/x"
