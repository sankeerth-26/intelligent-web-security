"""Transport protocol and deterministic fake; no network implementation exists."""

from __future__ import annotations

from typing import Protocol

from app.execution.target import NormalizedTarget

from .contracts import ReconnaissanceTransportError, TransportResponse


class ReconnaissanceTransport(Protocol):
    async def get_metadata(
        self, target: NormalizedTarget, *, max_response_bytes: int
    ) -> TransportResponse: ...


class AddressResolver(Protocol):
    """Injected address evidence source; no resolver implementation is provided."""

    async def resolve(self, target: NormalizedTarget) -> tuple[str, ...]: ...


class FakeReconnaissanceTransport:
    """Local deterministic transport used by tests; it never opens a connection."""

    def __init__(
        self,
        response: TransportResponse | None = None,
        *,
        error: ReconnaissanceTransportError | None = None,
    ) -> None:
        if response is not None and error is not None:
            raise ValueError("Fake transport accepts a response or an error, not both.")
        self._response = response or TransportResponse(
            status_code=200,
            content_type="text/html; charset=utf-8",
            bytes_received=0,
            headers={},
        )
        self._error = error
        self.calls = 0
        self.last_max_response_bytes: int | None = None

    async def get_metadata(
        self, _target: NormalizedTarget, *, max_response_bytes: int
    ) -> TransportResponse:
        self.calls += 1
        self.last_max_response_bytes = max_response_bytes
        if self._error is not None:
            raise self._error
        return self._response
