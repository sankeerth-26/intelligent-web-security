"""Authorization for local lab assessments: origin, approvals and sessions.

Lab mode is off unless ``LAB_TARGET_ORIGIN`` is set. An operator approves one
pending assessment. Starting it uses up the approval and opens a session that is
checked before every request. Everything is held in memory, so a restart ends it.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import StrEnum
import threading
import uuid

from sqlalchemy.orm import Session

from app.authorization.contracts import ManualApprovalRecord, QueryPolicy
from app.config import parse_lab_origin
from app.execution.target import (
    NormalizedTarget,
    TargetNormalizationError,
    normalize_target_url,
)
from app.execution_mode import ExecutionMode
from app.lab_profile import LabProfile, ProfileRequest
from app.models import Assessment, TargetApplication
from app.reconnaissance.contracts import (
    MAX_LAB_REQUESTS,
    ReconErrorCode,
    ReconnaissancePolicyError,
)

LAB_HOST = "127.0.0.1"
APPROVAL_LIFETIME = timedelta(minutes=5)
# The operator must send exactly this text.
LAB_CONFIRMATION = "I am authorized to assess this local application"
# Longer than the 30-second limit of one run, and never longer than the approval.
SESSION_LIFETIME = timedelta(seconds=45)


class LabRefusal(StrEnum):
    """Why an approval or a start was refused. The dashboard explains each value."""

    NOT_CONFIGURED = "lab_not_configured"
    NOT_LOCAL = "approval_not_local"
    ADDRESS_MISMATCH = "lab_address_mismatch"
    NOT_APPROVABLE = "assessment_not_approvable"
    APPROVAL_MISSING = "approval_missing"
    APPROVAL_EXPIRED = "approval_expired"
    APPROVAL_USED = "approval_already_used"
    BUSY = "lab_busy"
    BROWSER_UNAVAILABLE = "lab_browser_unavailable"


REFUSAL_MESSAGES = {
    LabRefusal.NOT_CONFIGURED: "Local lab mode is not configured",
    LabRefusal.NOT_LOCAL: "Approvals must come from this computer",
    LabRefusal.ADDRESS_MISMATCH: "The address is not the configured lab address",
    LabRefusal.NOT_APPROVABLE: "Only a pending local lab assessment can be approved",
    LabRefusal.APPROVAL_MISSING: "Approve this local lab assessment before starting it",
    LabRefusal.APPROVAL_EXPIRED: "The approval has expired",
    LabRefusal.APPROVAL_USED: "This assessment was already started, so its approval is used",
    LabRefusal.BUSY: "Another local lab assessment is running or still stopping",
    LabRefusal.BROWSER_UNAVAILABLE: (
        "The local lab browser capability is not installed on this computer"
    ),
}


class LabApprovalError(Exception):
    """An approval or start was refused. The message is fixed and safe to show."""

    def __init__(self, reason: LabRefusal) -> None:
        self.reason = reason
        super().__init__(REFUSAL_MESSAGES[reason])


@dataclass(frozen=True, slots=True)
class LabOrigin:
    """The one address that lab mode may contact."""

    port: int

    @classmethod
    def parse(cls, value: str) -> LabOrigin:
        origin = parse_lab_origin(value)
        if origin is None:
            raise ValueError("A lab origin is required.")
        return cls(int(origin.rpartition(":")[2]))

    @property
    def url(self) -> str:
        return f"http://{LAB_HOST}:{self.port}"

    def is_origin_of(self, target: NormalizedTarget) -> bool:
        return (target.scheme, target.hostname, target.effective_port) == (
            "http",
            LAB_HOST,
            self.port,
        )

    def is_target(self, base_url: str) -> bool:
        """Return True for the origin itself. A path or a query is not accepted."""
        try:
            target = normalize_target_url(base_url)
        except TargetNormalizationError:
            return False
        return (
            self.is_origin_of(target)
            and target.path == "/"
            and not target.has_query
            and not target.has_fragment
        )


class LabDestinationPolicy:
    """Accept the configured loopback address and nothing else.

    This does not relax ``DestinationSafetyPolicy``, which keeps rejecting
    loopback addresses for every other assessment.
    """

    def __init__(self, origin: LabOrigin) -> None:
        self._origin = origin

    def validate(
        self, target: NormalizedTarget, resolved_addresses: tuple[str, ...] = ()
    ) -> tuple[str, ...]:
        if not self._origin.is_origin_of(target) or resolved_addresses != (LAB_HOST,):
            raise ReconnaissancePolicyError(ReconErrorCode.UNSAFE_DESTINATION)
        return resolved_addresses


class LabAddressResolver:
    """Return the literal address. No name is ever looked up."""

    async def resolve(self, _target: NormalizedTarget) -> tuple[str, ...]:
        return (LAB_HOST,)


@dataclass(frozen=True, slots=True)
class LabApproval:
    assessment_id: int
    target_id: int
    issued_at: datetime
    expires_at: datetime


@dataclass(slots=True)
class LabAuthorizationSession:
    """Permission for one run. ``authorize_request`` must precede every request."""

    session_id: str
    approval: LabApproval
    origin: LabOrigin
    profile: LabProfile
    expires_at: datetime
    _is_running: Callable[[], bool] = field(repr=False)
    _clock: Callable[[], datetime] = field(repr=False)
    request_count: int = 0
    # True from before a request until its connection is known to be closed.
    connection_open: bool = False
    revoked_at: datetime | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def assessment_id(self) -> int:
        return self.approval.assessment_id

    @property
    def is_open(self) -> bool:
        return self.revoked_at is None and self._clock() < self.expires_at

    def revoke(self) -> None:
        with self._lock:
            if self.revoked_at is None:
                self.revoked_at = self._clock()

    def check(self) -> None:
        """Raise if the run must stop, whatever the reason."""
        if self.revoked_at is not None:
            raise ReconnaissancePolicyError(ReconErrorCode.CANCELLED)
        if self._clock() >= self.expires_at:
            raise ReconnaissancePolicyError(ReconErrorCode.AUTHORIZATION_EXPIRED)
        try:
            running = self._is_running()
        except Exception:
            running = False
        if not running:
            raise ReconnaissancePolicyError(ReconErrorCode.CANCELLED)

    def authorize_request(self, origin: LabOrigin, request: ProfileRequest) -> None:
        """Check everything again and count the request, or raise."""
        with self._lock:
            self.check()
            if origin != self.origin or not any(
                request is allowed for allowed in self.profile.requests
            ):
                raise ReconnaissancePolicyError(ReconErrorCode.SCOPE_DENIED)
            if self.request_count >= MAX_LAB_REQUESTS:
                raise ReconnaissancePolicyError(
                    ReconErrorCode.REQUEST_BUDGET_EXHAUSTED
                )
            self.request_count += 1


class LabAuthorizationRegistry:
    """Hold unused approvals and the one current session.

    Closing a session forbids further requests at once, but one may still be open.
    A run that has begun therefore keeps the lab until ``finish`` reports its end.
    There is no time limit for that: if the end is never reported, or a connection
    may still be open then, the lab stays busy until the backend restarts.

    It also serves as the approval store of ``AssessmentGrantProvider``, so a lab
    run passes the existing grant checks as well.
    """

    def __init__(
        self,
        origin: LabOrigin,
        profile: LabProfile,
        session_factory: Callable[[], Session],
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.origin = origin
        self.profile = profile
        self._session_factory = session_factory
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._approvals: dict[int, LabApproval] = {}
        self._session: LabAuthorizationSession | None = None
        self._run_active = False
        self._stopped = False
        self._lock = threading.Lock()

    def approve(self, assessment_id: int) -> LabApproval:
        """Approve one pending lab assessment. An unused approval is replaced."""
        with self._session_factory() as session:
            assessment = session.get(Assessment, assessment_id)
            if (
                assessment is None
                or assessment.status != "pending"
                or assessment.execution_mode != ExecutionMode.LOCAL_LAB
                or assessment.lab_profile != self.profile.profile_id
            ):
                raise LabApprovalError(LabRefusal.NOT_APPROVABLE)
            target = session.get(TargetApplication, assessment.target_application_id)
            if target is None or not self.origin.is_target(target.base_url):
                raise LabApprovalError(LabRefusal.ADDRESS_MISMATCH)
            target_id = target.id
        now = self._clock()
        approval = LabApproval(assessment_id, target_id, now, now + APPROVAL_LIFETIME)
        with self._lock:
            self._approvals[assessment_id] = approval
        return approval

    def consume(self, assessment_id: int) -> LabAuthorizationSession:
        """Use up the approval and open its session, or raise and change nothing."""
        with self._lock:
            # A closed session whose run never began is safe to replace, because
            # ``begin`` refuses it from now on.
            if self._run_active or (self._session is not None and self._session.is_open):
                raise LabApprovalError(LabRefusal.BUSY)
            approval = self._approvals.pop(assessment_id, None)
            now = self._clock()
            if approval is None:
                raise LabApprovalError(LabRefusal.APPROVAL_MISSING)
            if approval.expires_at <= now:
                raise LabApprovalError(LabRefusal.APPROVAL_EXPIRED)
            self._session = LabAuthorizationSession(
                session_id=f"lab-{uuid.uuid4().hex}",
                approval=approval,
                origin=self.origin,
                profile=self.profile,
                expires_at=min(now + SESSION_LIFETIME, approval.expires_at),
                _is_running=lambda: self._assessment_is_running(assessment_id),
                _clock=self._clock,
            )
            return self._session

    def begin(self, assessment_id: int) -> LabAuthorizationSession | None:
        """Hand the open session to its run, once. Only ``finish`` frees the lab then."""
        with self._lock:
            session = self._session
            if (
                self._run_active
                or session is None
                or session.assessment_id != assessment_id
                or not session.is_open
            ):
                return None
            self._run_active = True
            return session

    def finish(self, session: LabAuthorizationSession) -> None:
        """End the session of a finished run and free the lab.

        The lab stays busy if the last connection is not known to be closed.
        """
        session.revoke()
        with self._lock:
            if self._session is session and not session.connection_open:
                self._session = None
                self._run_active = False

    def session_for(self, assessment_id: int) -> LabAuthorizationSession | None:
        with self._lock:
            session = self._session
        if session is None or session.assessment_id != assessment_id:
            return None
        return session if session.is_open else None

    def revoke(self, assessment_id: int) -> None:
        """End the approval and the session of one assessment, if there are any.

        This does not free the lab while the run is active.
        """
        with self._lock:
            self._approvals.pop(assessment_id, None)
            session = self._session
        if session is not None and session.assessment_id == assessment_id:
            session.revoke()

    def revoke_all(self) -> None:
        with self._lock:
            self._approvals.clear()
            session = self._session
        if session is not None:
            session.revoke()

    def stop(self) -> None:
        """Refuse every further request. Uses no lock, so a signal handler may call it."""
        self._stopped = True

    def get(self, approval_id: str) -> ManualApprovalRecord | None:
        """Return the record of the open session for the existing grant checks."""
        with self._lock:
            session = self._session
        if session is None or session.session_id != approval_id:
            return None
        return ManualApprovalRecord(
            approval_id=session.session_id,
            target_application_id=session.approval.target_id,
            assessment_id=session.assessment_id,
            approved_scheme="http",
            approved_hostname=LAB_HOST,
            approved_port=self.origin.port,
            allowed_path_prefix="/",
            query_policy=QueryPolicy.DENY_NON_EMPTY,
            issued_at=session.approval.issued_at,
            expires_at=session.expires_at,
            approval_statement="Operator approval for one local lab assessment",
            audit_reference=f"LAB-{session.assessment_id}",
            revoked_at=session.revoked_at,
        )

    def _assessment_is_running(self, assessment_id: int) -> bool:
        if self._stopped:
            return False
        with self._session_factory() as session:
            assessment = session.get(Assessment, assessment_id)
            return assessment is not None and assessment.status == "running"
