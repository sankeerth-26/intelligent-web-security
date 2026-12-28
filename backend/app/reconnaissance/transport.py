"""Transport protocol and deterministic fake; no network implementation exists."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Protocol

from app.execution.target import NormalizedTarget
from app.simulated_probes import ProbeFixture

from .contracts import ReconnaissanceTransportError, TransportResponse


class ReconnaissanceTransport(Protocol):
    async def get_metadata(
        self, target: NormalizedTarget, *, max_response_bytes: int
    ) -> TransportResponse: ...


class AddressResolver(Protocol):
    """Injected address evidence source; no resolver implementation is provided."""

    async def resolve(self, target: NormalizedTarget) -> tuple[str, ...]: ...


class FakeReconnaissanceTransport:
    """Local deterministic transport; it never opens a connection.

    ``scenarios`` optionally maps a hostname to its own canned result, and
    ``probe_fixtures`` a reserved ``.test`` hostname to synthetic page text.
    """

    def __init__(
        self,
        response: TransportResponse | None = None,
        *,
        error: ReconnaissanceTransportError | None = None,
        scenarios: Mapping[str, TransportResponse | ReconnaissanceTransportError]
        | None = None,
        probe_fixtures: Mapping[str, ProbeFixture] | None = None,
    ) -> None:
        if response is not None and error is not None:
            raise ValueError("Fake transport accepts a response or an error, not both.")
        # Lazy import avoids a package-initialisation cycle (reconnaissance/__init__
        # -> executor -> transport). Synthetic page text stays confined to reserved
        # .test hosts and the fixed demonstration allowlist; nothing else.
        from app.simulation import is_simulation_host

        if any(not is_simulation_host(hostname) for hostname in probe_fixtures or ()):
            raise ValueError(
                "Synthetic page text is limited to reserved .test or allowlisted demo hosts."
            )
        self._response = response or TransportResponse(
            status_code=200,
            content_type="text/html; charset=utf-8",
            bytes_received=0,
            headers={},
        )
        self._error = error
        self._scenarios = dict(scenarios or {})
        self._probe_fixtures = dict(probe_fixtures or {})
        self.calls = 0
        self.last_max_response_bytes: int | None = None

    async def get_metadata(
        self, target: NormalizedTarget, *, max_response_bytes: int
    ) -> TransportResponse:
        self.calls += 1
        self.last_max_response_bytes = max_response_bytes
        if self._error is not None:
            raise self._error
        scenario = self._scenarios.get(target.hostname, self._response)
        if isinstance(scenario, ReconnaissanceTransportError):
            raise ReconnaissanceTransportError(scenario.code)
        return scenario

    def get_probe_fixture(self, target: NormalizedTarget) -> ProbeFixture | None:
        """Return the synthetic page text for a host. This is not a request."""
        return self._probe_fixtures.get(target.hostname)
