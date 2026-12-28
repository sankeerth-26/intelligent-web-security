"""Decide what a headless-browser XSS check observed.

The browser transport passes one structured observation in, and only a fixed signal
leaves this module. No page text, DOM, screenshot or payload is read or kept here.
This is separate from ``lab_probes`` (HTTP SQL injection) and from ``simulated_probes``
(synthetic pages); a browser result never mixes with either.

A finding is confirmed ONLY when our own per-run marker was handed back from inside the
authorized page's top frame by code that actually executed. Mere reflection of the
payload text, a mismatched marker, or execution reported from any other frame is never
confirmed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from urllib.parse import urlsplit


class LabXssProbeResult(StrEnum):
    CONFIRMED = "confirmed"
    INCONCLUSIVE = "inconclusive"
    NEGATIVE = "negative"


class LabXssSignal(StrEnum):
    EXECUTED_WITH_MARKER = "lab_xss_executed_with_run_marker"
    MARKER_MISMATCH = "lab_xss_execution_marker_mismatch"
    WRONG_FRAME = "lab_xss_execution_outside_authorized_frame"
    REFLECTED_NOT_EXECUTED = "lab_xss_reflected_without_execution"
    NO_REFLECTION = "lab_xss_no_reflection_or_execution"


@dataclass(frozen=True, slots=True)
class BrowserXssEvidence:
    """What the browser reported for one run. ``expected_marker`` is this run's nonce.

    ``executed`` means our bound callback fired from page JavaScript. ``returned_marker``
    is whatever that callback was handed. ``frame_authorized`` means the callback fired
    from the top frame of the authorized lab URL. ``reflected`` means the payload text was
    seen in the page without any execution.
    """

    expected_marker: str
    executed: bool = False
    returned_marker: str | None = field(default=None, repr=False)
    frame_authorized: bool = False
    reflected: bool = False


@dataclass(frozen=True, slots=True)
class BrowserXssObservation:
    path: str
    parameter: str
    result: LabXssProbeResult
    signal: LabXssSignal


Verdict = tuple[LabXssProbeResult, LabXssSignal]


def judge_browser_xss(evidence: BrowserXssEvidence) -> Verdict:
    """Map one browser observation to a fixed verdict.

    Only genuine execution, from the authorized frame, carrying this run's marker, is
    confirmed. Everything else is inconclusive or negative; reflection alone is never
    confirmed.
    """
    if evidence.executed:
        if not evidence.frame_authorized:
            return LabXssProbeResult.INCONCLUSIVE, LabXssSignal.WRONG_FRAME
        if evidence.returned_marker != evidence.expected_marker:
            return LabXssProbeResult.INCONCLUSIVE, LabXssSignal.MARKER_MISMATCH
        return LabXssProbeResult.CONFIRMED, LabXssSignal.EXECUTED_WITH_MARKER
    if evidence.reflected:
        return LabXssProbeResult.INCONCLUSIVE, LabXssSignal.REFLECTED_NOT_EXECUTED
    return LabXssProbeResult.NEGATIVE, LabXssSignal.NO_REFLECTION


def url_within_origin(url: str, scheme: str, host: str, port: int) -> bool:
    """True only for an http(s) URL whose host and port are exactly the lab origin.

    Used to allow one navigation and abort every other request, redirect and subresource.
    ``localhost``, ``127.0.0.2``, ``0.0.0.0``, ``[::1]`` and any other port are NOT the
    authorized origin and return False.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if parts.scheme != scheme:
        return False
    if parts.hostname != host:
        return False
    try:
        effective_port = parts.port
    except ValueError:
        return False
    if effective_port is None:
        effective_port = 443 if parts.scheme == "https" else 80
    return effective_port == port
