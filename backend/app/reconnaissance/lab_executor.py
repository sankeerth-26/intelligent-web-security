"""Run a lab assessment through the existing authorization and execution checks."""

from __future__ import annotations

from app.authorization.provider import AssessmentGrantProvider
from app.execution_mode import ExecutionMode
from app.lab import (
    LabAddressResolver,
    LabAuthorizationSession,
    LabDestinationPolicy,
)
from app.lab_probes import LabSqlObservation

from .contracts import ReconnaissanceRequest
from .executor import ReconnaissanceExecutor, _Stage2AReconExecutor
from .lab_transport import LabHttpTransport, LabRun


class _LabRequestExecutor(_Stage2AReconExecutor):
    _transport: LabRun

    @property
    def request_count(self) -> int:
        return self._transport.request_count

    @property
    def target_version(self) -> str | None:
        return self._transport.target_version


class LabReconnaissanceExecutor(ReconnaissanceExecutor):
    """The standard executor with the lab transport and the lab destination policy."""

    execution_mode = ExecutionMode.LOCAL_LAB

    def __init__(
        self,
        transport: LabHttpTransport,
        session: LabAuthorizationSession,
        *,
        grant_provider: AssessmentGrantProvider,
    ) -> None:
        self._run = LabRun(transport, session)
        super().__init__(
            self._run,
            grant_provider=grant_provider,
            resolver=LabAddressResolver(),
            destination_policy=LabDestinationPolicy(session.origin),
        )

    def sql_observation(self) -> LabSqlObservation | None:
        """The result of the SQL injection test, or None if it did not finish.

        It is kept apart from ``probe_evidence``, which is for synthetic pages only.
        """
        return self._run.sql_observation

    def _create_adapter(self, request: ReconnaissanceRequest) -> _LabRequestExecutor:
        return _LabRequestExecutor(request, self._transport, request.limits)
