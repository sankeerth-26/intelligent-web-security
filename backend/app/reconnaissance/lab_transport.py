"""The only code in this application that opens an HTTP connection to a target.

It sends GET requests from a fixed profile to one literal loopback address. Some
profiles include fixed SQL injection test input; see ``lab_profile``. The
address comes from the configuration, not from a target record, and every request
is authorized by the session first. Page text never leaves this module.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Coroutine
from dataclasses import dataclass, field
import logging
from typing import Any

from typing import TYPE_CHECKING

import httpcore
import httpx

from app.browser_probes import BrowserXssObservation
from app.execution.target import NormalizedTarget
from app.lab import LAB_HOST, LabAuthorizationSession, LabOrigin
from app.lab_probes import (
    LabSqlObservation,
    SearchReply,
    check_normal_search,
    judge_test,
    read_search_reply,
)
from app.lab_profile import ProfileRequest, SqlInjectionTest

from .contracts import (
    ALLOWED_METADATA_HEADERS,
    MAX_RESPONSE_BYTES,
    ReconErrorCode,
    ReconnaissanceTransportError,
    TransportResponse,
)

if TYPE_CHECKING:
    from app.reconnaissance.browser_transport import BrowserXssProbe

REQUEST_TIMEOUT_SECONDS = 5.0
PAUSE_SECONDS = 0.1
USER_AGENT = "Sentinel-Local-Lab/1"

# These libraries log request addresses and headers at the lower levels.
for _name in ("httpx", "httpcore"):
    logging.getLogger(_name).setLevel(logging.WARNING)


@dataclass(frozen=True, slots=True)
class LabResponse:
    status_code: int
    headers: dict[str, str] = field(repr=False)
    body: bytes = field(repr=False)


class _Connection:
    """Follow the connection of one request through the trace events of httpcore."""

    def __init__(self) -> None:
        self.stream: httpcore.AsyncNetworkStream | None = None
        self.attempt_unclear = False

    async def trace(self, event: str, info: dict[str, Any]) -> None:
        if event == "connection.connect_tcp.started":
            self.attempt_unclear = True
        elif event == "connection.connect_tcp.complete":
            self.stream = info["return_value"]
            self.attempt_unclear = False
        elif event == "connection.connect_tcp.failed":
            # A refused attempt opened nothing. After an interrupted one, nobody
            # can tell.
            self.attempt_unclear = not isinstance(
                info["exception"], httpcore.ConnectError
            )


async def _uninterrupted(cleanup: Coroutine[Any, Any, None]) -> None:
    """Wait until ``cleanup`` has ended, however often this task is cancelled.

    A cancellation is reported afterwards. An error of the cleanup is raised too,
    unless the task was cancelled.
    """
    task = asyncio.create_task(cleanup)
    cancelled = False
    while not task.done():
        try:
            await asyncio.wait({task})
        except asyncio.CancelledError:
            cancelled = True
    if cancelled:
        if not task.cancelled():
            task.exception()  # Mark it as seen. The session still shows the failure.
        raise asyncio.CancelledError
    task.result()


class LabHttpTransport:
    """Send one authorized request at a time, without any automatic behaviour.

    ``http_transport`` exists for tests, which pass ``httpx.MockTransport``.
    """

    def __init__(
        self,
        origin: LabOrigin,
        *,
        http_transport: httpx.AsyncBaseTransport | None = None,
        request_timeout: float = REQUEST_TIMEOUT_SECONDS,
    ) -> None:
        self._origin = origin
        self._http_transport = http_transport
        self._request_timeout = request_timeout

    async def send(
        self,
        session: LabAuthorizationSession,
        request: ProfileRequest,
        *,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> LabResponse:
        session.authorize_request(self._origin, request)
        try:
            # httpx limits each single read. This limits the request as a whole,
            # so a server cannot keep it open by sending one byte at a time.
            async with asyncio.timeout(self._request_timeout):
                return await self._send(session, request, max_response_bytes)
        except (TimeoutError, httpx.HTTPError, httpx.InvalidURL, OSError):
            raise ReconnaissanceTransportError(
                ReconErrorCode.LAB_UNREACHABLE
            ) from None

    async def _send(
        self,
        session: LabAuthorizationSession,
        request: ProfileRequest,
        max_response_bytes: int,
    ) -> LabResponse:
        # A new client for each request keeps no cookies and no connection.
        # trust_env=False ignores proxy variables and .netrc credentials.
        client = httpx.AsyncClient(
            transport=self._http_transport or httpx.AsyncHTTPTransport(
                retries=0, trust_env=False
            ),
            trust_env=False,
            follow_redirects=False,
            timeout=self._request_timeout,
        )
        connection = _Connection()
        session.connection_open = True
        try:
            return await self._exchange(
                client, connection, session, request, max_response_bytes
            )
        finally:
            await _uninterrupted(self._close(client, connection, session))

    @staticmethod
    async def _close(
        client: httpx.AsyncClient,
        connection: _Connection,
        session: LabAuthorizationSession,
    ) -> None:
        """Close everything. Only a complete success marks the connection as closed."""
        try:
            await client.aclose()
        finally:
            # httpx forgets a connection when its own closing was interrupted, so
            # close it here as well. Closing twice is harmless.
            if connection.stream is not None:
                await connection.stream.aclose()
        session.connection_open = connection.attempt_unclear

    async def _exchange(
        self,
        client: httpx.AsyncClient,
        connection: _Connection,
        session: LabAuthorizationSession,
        request: ProfileRequest,
        max_response_bytes: int,
    ) -> LabResponse:
        async with client.stream(
            "GET",
            self._origin.url + request.target,
            headers={
                "accept": request.accept,
                "accept-encoding": "identity",
                "connection": "close",
                "user-agent": USER_AGENT,
            },
            extensions={"trace": connection.trace},
        ) as response:
            self._check_peer(response)
            if response.headers.get("content-encoding", "identity") != "identity":
                raise ReconnaissanceTransportError(
                    ReconErrorCode.INVALID_RESPONSE_METADATA
                )
            body = bytearray()
            async for chunk in response.aiter_raw():
                session.check()
                if len(body) + len(chunk) > max_response_bytes:
                    raise ReconnaissanceTransportError(
                        ReconErrorCode.RESPONSE_TOO_LARGE
                    )
                body += chunk
            return LabResponse(
                status_code=response.status_code,
                # Set-Cookie and every other header are dropped here.
                headers={
                    name: value
                    for name, value in response.headers.items()
                    if name in ALLOWED_METADATA_HEADERS
                },
                body=bytes(body),
            )

    def _check_peer(self, response: httpx.Response) -> None:
        """Refuse a reply unless it came from the configured address and port."""
        stream = response.extensions.get("network_stream")
        peer = stream.get_extra_info("server_addr") if stream is not None else None
        if not peer or tuple(peer[:2]) != (LAB_HOST, self._origin.port):
            raise ReconnaissanceTransportError(ReconErrorCode.UNSAFE_DESTINATION)


class LabRun:
    """Run the profile once: recognize the application, then read its page.

    Only after both succeeded may a profile send its test input.
    """

    def __init__(
        self,
        transport: LabHttpTransport,
        session: LabAuthorizationSession,
        *,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        browser: "BrowserXssProbe | None" = None,
        run_marker: str | None = None,
    ) -> None:
        self._transport = transport
        self._session = session
        self._sleep = sleep
        self._browser = browser
        self._run_marker = run_marker
        self.target_version: str | None = None
        # Stays None unless the whole test ran or was found impossible.
        self.sql_observation: LabSqlObservation | None = None
        self.xss_observation: BrowserXssObservation | None = None

    @property
    def request_count(self) -> int:
        return self._session.request_count

    async def get_metadata(
        self, target: NormalizedTarget, *, max_response_bytes: int
    ) -> TransportResponse:
        if not self._session.origin.is_target(target.original_url):
            raise ReconnaissanceTransportError(ReconErrorCode.SCOPE_DENIED)
        profile = self._session.profile
        identity = await self._transport.send(
            self._session, profile.identity, max_response_bytes=max_response_bytes
        )
        version = (
            profile.read_version(identity.body) if identity.status_code == 200 else None
        )
        if version is None or not profile.supports(version):
            raise ReconnaissanceTransportError(ReconErrorCode.TARGET_NOT_RECOGNIZED)

        await self._sleep(PAUSE_SECONDS)
        page = await self._transport.send(
            self._session, profile.page, max_response_bytes=max_response_bytes
        )
        if page.status_code != 200 or profile.page_marker.encode() not in page.body:
            raise ReconnaissanceTransportError(ReconErrorCode.TARGET_NOT_RECOGNIZED)
        self.target_version = version
        if profile.sql_injection is not None:
            self.sql_observation = await self._test_sql_injection(
                profile.sql_injection, max_response_bytes
            )
        if profile.browser_xss is not None and self._browser is not None:
            # Only after the application is recognized may the browser check run, against
            # the same authorized origin and within the same one-use approval.
            self.xss_observation = await self._browser.observe(
                self._session, profile.browser_xss, run_marker=self._run_marker or ""
            )
        return TransportResponse(
            status_code=page.status_code,
            content_type=page.headers.get("content-type"),
            bytes_received=len(page.body),
            headers=page.headers,
        )

    async def _test_sql_injection(
        self, test: SqlInjectionTest, max_response_bytes: int
    ) -> LabSqlObservation:
        async def search(request: ProfileRequest) -> SearchReply:
            await self._sleep(PAUSE_SECONDS)
            response = await self._transport.send(
                self._session, request, max_response_bytes=max_response_bytes
            )
            return read_search_reply(
                response.status_code, response.headers.get("content-type"), response.body
            )

        normal = await search(test.normal)
        verdict = check_normal_search(normal, await search(test.normal_repeat))
        if verdict is None:
            quote = await search(test.quote)
            pairs = [
                (await search(true), await search(false)) for true, false in test.pairs
            ]
            verdict = judge_test(normal, quote, pairs)
        parameter, _ = test.normal.search
        return LabSqlObservation(test.normal.path, parameter, *verdict)
