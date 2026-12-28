"""Opt-in simulation support: reserved-host approvals and synthetic responses.

Nothing here performs network activity. Automatic approvals are limited to
hosts under the reserved ``.test`` top-level domain (RFC 2606), are held in
memory, expire quickly, and still pass through every existing authorization and
destination check. They are only wired to ``FakeReconnaissanceTransport``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Protocol

from app.authorization.contracts import ManualApprovalRecord, QueryPolicy
from app.execution.target import NormalizedTarget
from app.reconnaissance.contracts import (
    ReconErrorCode,
    ReconnaissanceTransportError,
    TransportResponse,
)
from app.simulated_probes import (
    XSS_PROBE_INPUT,
    ProbeFixture,
    ReflectionFixture,
    SqlInjectionFixture,
)

RESERVED_SUFFIX = ".test"
APPROVAL_LIFETIME = timedelta(seconds=60)

# A fixed, explicit allowlist of real demonstration URLs the exhibition may assess
# in SIMULATED mode only. Like the reserved .test hosts, they are NEVER contacted:
# every byte comes from the hand-written synthetic fixtures below, served by
# FakeReconnaissanceTransport. Listing a host here adds no network path whatsoever,
# and findings produced for it are synthetic and must never be read as real.
SIMULATED_DEMO_HOSTS = frozenset(
    {
        "www.saucedemo.com",
        "www.dbit.edu.in",
        "broken-workshop.dequelabs.com",
    }
)


class _ApprovalStore(Protocol):
    def get(self, approval_id: str) -> ManualApprovalRecord | None: ...

    def set(self, record: ManualApprovalRecord) -> None: ...

    def revoke(self, approval_id: str) -> bool: ...


def is_simulation_host(hostname: str) -> bool:
    """Return True for a reserved .test name or an allowlisted demonstration host."""
    if hostname in SIMULATED_DEMO_HOSTS:
        return True
    return hostname.endswith(RESERVED_SUFFIX) and hostname != RESERVED_SUFFIX


class SimulationApprovalIssuer:
    """Issue one short-lived approval per run for a reserved .test target."""

    def __init__(
        self,
        store: _ApprovalStore,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._store = store
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def issue(
        self,
        target: NormalizedTarget,
        *,
        target_id: int,
        assessment_id: int,
        approval_id: str,
    ) -> bool:
        """Store an approval and return True, or return False and change nothing."""
        if not is_simulation_host(target.hostname):
            return False
        # Never replace an existing decision, including an expired or revoked one.
        if self._store.get(approval_id) is not None:
            return False
        now = self._clock()
        self._store.set(
            ManualApprovalRecord(
                approval_id=approval_id,
                target_application_id=target_id,
                assessment_id=assessment_id,
                approved_scheme=target.scheme,
                approved_hostname=target.hostname,
                approved_port=target.effective_port,
                allowed_path_prefix=target.path,
                query_policy=QueryPolicy.DENY_NON_EMPTY,
                issued_at=now,
                expires_at=now + APPROVAL_LIFETIME,
                approval_statement="Automatic simulation approval for a reserved .test host",
                audit_reference=f"SIMULATION-{assessment_id}",
            )
        )
        return True

    def revoke(self, approval_id: str) -> None:
        self._store.revoke(approval_id)


@dataclass(frozen=True, slots=True)
class SyntheticScenario:
    """A canned response (or error) served for one reserved hostname."""

    url: str
    hostname: str
    description: str
    result: TransportResponse | ReconnaissanceTransportError
    probes: ProbeFixture | None = None


def _response(headers: dict[str, str], *, status_code: int = 200) -> TransportResponse:
    return TransportResponse(
        status_code=status_code,
        content_type="text/html; charset=utf-8",
        headers={"content-type": "text/html; charset=utf-8", **headers},
        bytes_received=512,
    )


_COMPLIANT_HEADERS = {
    "x-content-type-options": "nosniff",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-frame-options": "DENY",
}

# Synthetic page text for the SQL injection and XSS checks. It is written by hand,
# analysed in memory, and never sent, rendered, stored or returned.
_PRODUCT = "<html><body><h1>Product 7</h1><p>Blue kettle, in stock.</p></body></html>"
_NO_PRODUCT = "<html><body><h1>No product found</h1></body></html>"
_SQL_ERROR = (
    "<html><body><pre>sqlite3.OperationalError: near \"'\": syntax error</pre>"
    "</body></html>"
)
_SEARCH = "<html><body><h1>Search</h1><p>Enter a word.</p></body></html>"
_ENCODED_INPUT = "&quot;&#x27;&gt;&lt;sentinelprobe&gt;"


def _search_result(shown: str) -> str:
    return f"<html><body><h1>Search</h1><p>Nothing found for {shown}</p></body></html>"


_SAFE_SQL = SqlInjectionFixture(
    parameter="id",
    baseline=_PRODUCT,
    baseline_repeat=_PRODUCT,
    quote_page=_NO_PRODUCT,
    true_page=_NO_PRODUCT,
    false_page=_NO_PRODUCT,
)
_SAFE_REFLECTION = ReflectionFixture(
    parameter="q", baseline=_SEARCH, page=_search_result(_ENCODED_INPUT)
)
_SAFE_PROBES = ProbeFixture((_SAFE_SQL,), (_SAFE_REFLECTION,))


def _sql_probes(**pages: str | None) -> ProbeFixture:
    pages = {"baseline": _PRODUCT, "baseline_repeat": _PRODUCT, **pages}
    return ProbeFixture(
        (SqlInjectionFixture(parameter="id", **pages),), (_SAFE_REFLECTION,)
    )


def _xss_probes(**pages: str | None) -> ProbeFixture:
    pages = {"baseline": _SEARCH, **pages}
    return ProbeFixture((_SAFE_SQL,), (ReflectionFixture(parameter="q", **pages),))


SYNTHETIC_SCENARIOS: tuple[SyntheticScenario, ...] = (
    SyntheticScenario(
        url="https://compliant.test/",
        hostname="compliant.test",
        description="All evaluated checks are compliant. Expected risk: none.",
        result=_response(_COMPLIANT_HEADERS),
        probes=_SAFE_PROBES,
    ),
    SyntheticScenario(
        url="https://missing-headers.test/",
        hostname="missing-headers.test",
        description="No security headers. Expected: four confirmed findings.",
        result=_response({}),
        probes=_SAFE_PROBES,
    ),
    SyntheticScenario(
        url="https://weak-policy.test/account",
        hostname="weak-policy.test",
        description="Headers are present but ineffective. Expected: confirmed findings.",
        result=_response(
            {
                "x-content-type-options": "sniff",
                "content-security-policy": "not-a-directive",
                "strict-transport-security": "max-age=0",
                "x-frame-options": "ALLOWALL",
            }
        ),
        probes=_SAFE_PROBES,
    ),
    SyntheticScenario(
        url="https://redirect.test/",
        hostname="redirect.test",
        description="A redirect that is not followed. Expected: potential findings, risk unknown.",
        result=_response({}, status_code=302),
        probes=_SAFE_PROBES,
    ),
    SyntheticScenario(
        url="https://ambiguous.test/",
        hostname="ambiguous.test",
        description="Conflicting HSTS values. Expected: one inconclusive check, risk unknown.",
        result=_response(
            {
                **_COMPLIANT_HEADERS,
                "strict-transport-security": "max-age=31536000, max-age=0",
            }
        ),
        probes=_SAFE_PROBES,
    ),
    SyntheticScenario(
        url="https://unavailable.test/",
        hostname="unavailable.test",
        description="A synthetic transport error. Expected: the assessment fails.",
        result=ReconnaissanceTransportError(ReconErrorCode.TRANSPORT_ERROR),
    ),
    SyntheticScenario(
        url="https://sqli-confirmed.test/products",
        hostname="sqli-confirmed.test",
        description="SQL injection: database error and true/false difference. Expected: confirmed, risk critical.",
        result=_response(_COMPLIANT_HEADERS),
        probes=_sql_probes(
            quote_page=_SQL_ERROR, true_page=_PRODUCT, false_page=_NO_PRODUCT
        ),
    ),
    SyntheticScenario(
        url="https://sqli-potential.test/products",
        hostname="sqli-potential.test",
        description="SQL injection: database error only. Expected: potential, risk unknown.",
        result=_response(_COMPLIANT_HEADERS),
        probes=_sql_probes(
            quote_page=_SQL_ERROR, true_page=_NO_PRODUCT, false_page=_NO_PRODUCT
        ),
    ),
    SyntheticScenario(
        url="https://sqli-safe.test/products",
        hostname="sqli-safe.test",
        description="SQL injection: input has no influence on the query. Expected: no findings.",
        result=_response(_COMPLIANT_HEADERS),
        probes=_SAFE_PROBES,
    ),
    SyntheticScenario(
        url="https://sqli-inconclusive.test/products",
        hostname="sqli-inconclusive.test",
        description="SQL injection: the normal page is unstable. Expected: inconclusive, risk unknown.",
        result=_response(_COMPLIANT_HEADERS),
        probes=_sql_probes(
            baseline_repeat=_NO_PRODUCT,
            quote_page=_SQL_ERROR,
            true_page=_PRODUCT,
            false_page=_NO_PRODUCT,
        ),
    ),
    SyntheticScenario(
        url="https://xss-confirmed.test/search",
        hostname="xss-confirmed.test",
        description="XSS: input returned as page markup. Expected: confirmed, risk high.",
        result=_response(_COMPLIANT_HEADERS),
        probes=_xss_probes(page=_search_result(XSS_PROBE_INPUT)),
    ),
    SyntheticScenario(
        url="https://xss-potential.test/search",
        hostname="xss-potential.test",
        description="XSS: input returned inside a comment. Expected: potential, risk unknown.",
        result=_response(_COMPLIANT_HEADERS),
        probes=_xss_probes(page=_search_result(f"<!-- {XSS_PROBE_INPUT} -->")),
    ),
    SyntheticScenario(
        url="https://xss-safe.test/search",
        hostname="xss-safe.test",
        description="XSS: input returned encoded. Expected: no findings.",
        result=_response(_COMPLIANT_HEADERS),
        probes=_SAFE_PROBES,
    ),
    SyntheticScenario(
        url="https://xss-inconclusive.test/search",
        hostname="xss-inconclusive.test",
        description="XSS: the test page is missing. Expected: inconclusive, risk unknown.",
        result=_response(_COMPLIANT_HEADERS),
        probes=_xss_probes(page=None),
    ),
)


# A combined fixture: a confirmed SQL injection AND a confirmed reflected XSS at once.
_SQLI_XSS_CONFIRMED = ProbeFixture(
    sql_injection=(
        SqlInjectionFixture(
            parameter="id",
            baseline=_PRODUCT,
            baseline_repeat=_PRODUCT,
            quote_page=_SQL_ERROR,
            true_page=_PRODUCT,
            false_page=_NO_PRODUCT,
        ),
    ),
    reflection=(
        ReflectionFixture(
            parameter="q", baseline=_SEARCH, page=_search_result(XSS_PROBE_INPUT)
        ),
    ),
)


# Repeatable simulated demonstration profiles for three allowlisted real URLs. Each
# is driven only by a fixed synthetic fixture above, so the same target always yields
# the same findings and CVSS scores. The site is never contacted; the standing mode
# notice (see execution_mode.SIMULATION_NOTICE) states this in every report.
DEMO_SCENARIOS: tuple[SyntheticScenario, ...] = (
    SyntheticScenario(
        url="https://www.saucedemo.com/",
        hostname="www.saucedemo.com",
        description=(
            "Simulated demonstration only (the site is never contacted): missing "
            "security headers and a confirmed reflected XSS in synthetic responses."
        ),
        result=_response({}),
        probes=_xss_probes(page=_search_result(XSS_PROBE_INPUT)),
    ),
    SyntheticScenario(
        url="https://www.dbit.edu.in/",
        hostname="www.dbit.edu.in",
        description=(
            "Simulated demonstration only (the site is never contacted): security "
            "headers present but ineffective; no injection in synthetic responses."
        ),
        result=_response(
            {
                "x-content-type-options": "sniff",
                "content-security-policy": "not-a-directive",
                "strict-transport-security": "max-age=0",
                "x-frame-options": "ALLOWALL",
            }
        ),
        probes=_SAFE_PROBES,
    ),
    SyntheticScenario(
        url="https://broken-workshop.dequelabs.com/",
        hostname="broken-workshop.dequelabs.com",
        description=(
            "Simulated demonstration only (the site is never contacted): missing "
            "security headers with a confirmed SQL injection and a confirmed XSS in "
            "synthetic responses."
        ),
        result=_response({}),
        probes=_SQLI_XSS_CONFIRMED,
    ),
)
