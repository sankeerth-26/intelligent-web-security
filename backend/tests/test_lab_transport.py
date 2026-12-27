"""Local lab transport: what is sent, to where, and when it stops.

``Wire`` replaces only the lowest layer of httpcore, so these tests see the real
bytes and the real connection address without opening a socket.
"""

from __future__ import annotations

import asyncio

import httpcore
import httpx
import pytest

from app.lab import (
    SESSION_LIFETIME,
    LabApproval,
    LabAuthorizationSession,
    LabOrigin,
)
from app.lab_profile import JUICE_SHOP
from app.models import utc_now
from app.reconnaissance.contracts import (
    MAX_RESPONSE_BYTES,
    ReconnaissancePolicyError,
    ReconnaissanceTransportError,
)
from app.reconnaissance.lab_transport import LabHttpTransport
from lab_support import (
    ORIGIN,
    PAGE,
    LabApp,
    block_network,
    page_reply,
    reply,
)

LAB = LabOrigin.parse(ORIGIN)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    block_network(monkeypatch)


def new_session(is_running=lambda: True):
    now = utc_now()
    return LabAuthorizationSession(
        session_id="lab-test",
        approval=LabApproval(1, 1, now, now + SESSION_LIFETIME),
        origin=LAB,
        profile=JUICE_SHOP,
        expires_at=now + SESSION_LIFETIME,
        _is_running=is_running,
        _clock=utc_now,
    )


def send(http_transport, *, session=None, request=JUICE_SHOP.page, **kwargs):
    transport = LabHttpTransport(LAB, http_transport=http_transport, **kwargs)
    return asyncio.run(transport.send(session or new_session(), request))


def failure(http_transport, **kwargs) -> str:
    with pytest.raises((ReconnaissanceTransportError, ReconnaissancePolicyError)) as error:
        send(http_transport, **kwargs)
    return error.value.code.value


class Wire(httpcore.AsyncNetworkBackend):
    def __init__(self, answer: bytes, peer=("127.0.0.1", 3000)) -> None:
        self.answer, self.peer = answer, peer
        self.connections: list[tuple[str, int]] = []
        self.sent = b""

    def transport(self) -> httpx.AsyncHTTPTransport:
        transport = httpx.AsyncHTTPTransport(trust_env=False)
        transport._pool = httpcore.AsyncConnectionPool(network_backend=self)
        return transport

    async def connect_tcp(self, host, port, **_kwargs):
        self.connections.append((host, port))
        return WireStream(self)

    async def sleep(self, seconds):
        raise AssertionError("A retry was attempted")


class WireStream(httpcore.AsyncNetworkStream):
    def __init__(self, wire: Wire) -> None:
        self.wire, self.rest = wire, wire.answer

    async def read(self, max_bytes, timeout=None):
        data, self.rest = self.rest[:max_bytes], self.rest[max_bytes:]
        return data

    async def write(self, buffer, timeout=None):
        self.wire.sent += buffer

    async def aclose(self):
        pass

    def get_extra_info(self, info):
        return self.wire.peer if info == "server_addr" else None


OK = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nhi"


def test_the_exact_bytes_and_address(monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "all_proxy"):
        monkeypatch.setenv(name, "http://203.0.113.9:8888")
    wire = Wire(OK)
    result = send(wire.transport())
    assert (result.status_code, result.body) == (200, b"hi")
    assert wire.connections == [("127.0.0.1", 3000)]
    head, _, body = wire.sent.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    assert body == b""
    assert lines[0] == b"GET / HTTP/1.1"
    assert {line.lower() for line in lines[1:]} == {
        b"host: 127.0.0.1:3000",
        b"accept: text/html",
        b"accept-encoding: identity",
        b"connection: close",
        b"user-agent: sentinel-local-lab/1",
    }


def test_the_default_client_ignores_the_environment(monkeypatch):
    """Without a test transport, httpx must not receive proxies or retries."""
    seen = {}

    class Recorder(httpx.MockTransport):
        def __init__(self, **kwargs):
            seen.update(kwargs)
            super().__init__(lambda _request: page_reply())

    real_client = httpx.AsyncClient

    def client(**kwargs):
        seen["client"] = kwargs
        return real_client(**kwargs)

    monkeypatch.setattr(httpx, "AsyncHTTPTransport", Recorder)
    monkeypatch.setattr(httpx, "AsyncClient", client)
    send(None)
    assert (seen["retries"], seen["trust_env"]) == (0, False)
    assert seen["client"]["trust_env"] is False
    assert seen["client"]["follow_redirects"] is False
    assert not {"proxy", "mounts", "auth", "cookies"} & seen["client"].keys()


def test_a_redirect_is_not_followed():
    wire = Wire(
        b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\n"
        b"Content-Length: 0\r\n\r\n"
    )
    assert send(wire.transport()).status_code == 302
    assert wire.connections == [("127.0.0.1", 3000)]


def test_cookies_are_neither_kept_nor_returned():
    app = LabApp()
    transport = LabHttpTransport(LAB, http_transport=app.transport)
    session = new_session()

    async def twice():
        first = await transport.send(session, JUICE_SHOP.page)
        await transport.send(session, JUICE_SHOP.page)
        return first

    result = asyncio.run(twice())
    assert all("cookie" not in request.headers for request in app.requests)
    assert set(result.headers) == {
        "content-type",
        "x-content-type-options",
        "x-frame-options",
    }


@pytest.mark.parametrize(
    "peer",
    [("127.0.0.1", 3001), ("127.0.0.2", 3000), ("203.0.113.9", 3000), None, ()],
)
def test_a_reply_from_another_address_is_refused(peer):
    assert failure(Wire(OK, peer=peer).transport()) == "unsafe_destination"


def test_a_reply_without_a_known_address_is_refused():
    assert failure(httpx.MockTransport(lambda _: httpx.Response(200))) == (
        "unsafe_destination"
    )


@pytest.mark.parametrize(
    "answer",
    [b"", b"not http\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort"],
)
def test_a_broken_reply_is_a_clear_failure(answer):
    wire = Wire(answer)
    assert failure(wire.transport()) == "lab_unreachable"
    assert len(wire.connections) == 1


def test_a_refused_connection_is_not_retried():
    calls = []

    def refuse(request):
        calls.append(request)
        raise httpx.ConnectError("refused by 127.0.0.1")

    assert failure(httpx.MockTransport(refuse)) == "lab_unreachable"
    assert len(calls) == 1


class Chunks(httpx.AsyncByteStream):
    def __init__(self, chunks, delay=0.0, after=lambda: None):
        self.chunks, self.delay, self.after = chunks, delay, after
        self.sent = 0

    async def __aiter__(self):
        for chunk in self.chunks:
            await asyncio.sleep(self.delay)
            self.sent += 1
            yield chunk
            self.after()


def test_the_size_limit_is_exact_and_stops_reading():
    fits = reply(stream=Chunks([b"x" * MAX_RESPONSE_BYTES]))
    assert len(send(httpx.MockTransport(lambda _: fits)).body) == MAX_RESPONSE_BYTES
    stream = Chunks([b"x" * 65536] * 100)
    assert failure(httpx.MockTransport(lambda _: reply(stream=stream))) == (
        "response_too_large"
    )
    assert stream.sent == 5


def test_a_slow_reply_cannot_hold_the_request_open():
    stream = Chunks([b"x"] * 1000, delay=0.02)
    code = failure(
        httpx.MockTransport(lambda _: reply(stream=stream)), request_timeout=0.2
    )
    assert code == "lab_unreachable"
    assert stream.sent < 30


def test_a_compressed_reply_is_refused():
    packed = reply(stream=Chunks([b"\x1f\x8b"]), headers={"content-encoding": "gzip"})
    assert failure(httpx.MockTransport(lambda _: packed)) == "invalid_response_metadata"


def test_nothing_is_sent_without_permission():
    app = LabApp()
    revoked = new_session()
    revoked.revoke()
    assert failure(app.transport, session=revoked) == "cancelled"
    stopped = new_session(is_running=lambda: False)
    assert failure(app.transport, session=stopped) == "cancelled"
    assert app.requests == []


def test_reading_stops_when_the_run_is_cancelled():
    session = new_session()
    stream = Chunks([b"x"] * 50, after=session.revoke)
    code = failure(
        httpx.MockTransport(lambda _: reply(stream=stream)), session=session
    )
    assert code == "cancelled"
    assert stream.sent == 2


def test_errors_and_objects_do_not_reveal_page_text():
    app = LabApp()
    result = send(app.transport)
    assert result.body == PAGE
    assert "PAGE-TEXT" not in repr(result) and "nosniff" not in repr(result)
