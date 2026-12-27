"""An in-memory Juice Shop stand-in and helpers for the local lab tests.

Nothing here opens a socket. The replies are written by hand; they are not
recordings of the real application.
"""

from __future__ import annotations

import asyncio
import json
import socket
import sqlite3

import httpx
import pytest

ORIGIN = "http://127.0.0.1:3000"
PORT = 3000
CONFIRMATION = "I am authorized to assess this local application"
VERSION_PATH = "/rest/admin/application-version"
SEARCH_PATH = "/rest/products/search"
BODY_SECRET = "PAGE-TEXT-THAT-MUST-NOT-LEAVE-MEMORY"
PAGE = f"<html><title>OWASP Juice Shop</title><p>{BODY_SECRET}</p></html>".encode()


def block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def blocked(*_args, **_kwargs):
        raise AssertionError("Network access attempted")

    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    # socket.connect itself is needed: Windows event loops use it internally.
    monkeypatch.setattr(asyncio.BaseEventLoop, "create_connection", blocked)


class Peer:
    """The part of a network stream that reports the connected address."""

    def __init__(self, address=("127.0.0.1", PORT)) -> None:
        self.address = address

    def get_extra_info(self, info: str):
        return self.address if info == "server_addr" else None


def reply(status=200, *, body=b"", headers=None, peer=None, stream=None):
    return httpx.Response(
        status,
        headers=headers or {},
        extensions={"network_stream": peer or Peer()},
        # Not "content": httpx would mark such a reply as already read.
        stream=stream if stream is not None else httpx.ByteStream(body),
    )


def version_reply(version="17.1.1"):
    return reply(
        body=f'{{"version":"{version}"}}'.encode(),
        headers={"content-type": "application/json"},
    )


def page_reply(**headers):
    return reply(
        body=PAGE,
        headers={
            "content-type": "text/html; charset=utf-8",
            "x-content-type-options": "nosniff",
            "x-frame-options": "SAMEORIGIN",
            "set-cookie": "session=COOKIE-SECRET",
            "x-powered-by": "HEADER-SECRET",
            **headers,
        },
    )


def json_reply(value, status=200):
    return reply(
        status,
        body=json.dumps(value).encode(),
        headers={"content-type": "application/json; charset=utf-8"},
    )


_COLUMNS = ("id", "name", "description", "deletedAt")
_PRODUCTS = (
    (1, "Apple Juice", BODY_SECRET, None),
    (2, "Banana Juice", "Yellow", None),
    (3, "Pomace", "Pressed apple", None),
    (4, "Apple Pie", "No longer sold", "2020-01-01"),
)


def product_search(query: str, *, vulnerable: bool) -> httpx.Response:
    """Answer a search from an in-memory SQLite table.

    The vulnerable query is the one in the published source code of Juice Shop
    20.5.0. The shape of its error reply is an assumption based on that code.
    """
    database = sqlite3.connect(":memory:")
    try:
        database.execute("CREATE TABLE Products (id, name, description, deletedAt)")
        database.executemany("INSERT INTO Products VALUES (?, ?, ?, ?)", _PRODUCTS)
        if vulnerable:
            rows = database.execute(
                f"SELECT * FROM Products WHERE ((name LIKE '%{query}%' OR description "
                f"LIKE '%{query}%') AND deletedAt IS NULL) ORDER BY name"
            )
        else:
            rows = database.execute(
                "SELECT * FROM Products WHERE ((name LIKE ? OR description LIKE ?) "
                "AND deletedAt IS NULL) ORDER BY name",
                (f"%{query}%",) * 2,
            )
        products = [dict(zip(_COLUMNS, row)) for row in rows]
    except sqlite3.OperationalError as error:
        message = f"SQLITE_ERROR: {error}"
        return json_reply({"error": {"message": message, "stack": BODY_SECRET}}, 500)
    finally:
        database.close()
    return json_reply({"status": "success", "data": products})


class LabApp:
    """Answers through httpx.MockTransport and records every request."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.replies = {VERSION_PATH: version_reply, "/": page_reply}
        self.search = lambda query: product_search(query, vulnerable=True)
        self.before_reply = lambda request: None
        self.transport = httpx.MockTransport(self._handle)

    @property
    def paths(self) -> list[str]:
        return [request.url.raw_path.decode() for request in self.requests]

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        self.before_reply(request)
        if request.url.path == SEARCH_PATH:
            return self.search(request.url.params["q"])
        return self.replies[request.url.path]()
