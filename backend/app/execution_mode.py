"""How an assessment gets its evidence. The mode is stored with each assessment."""

from __future__ import annotations

from enum import StrEnum

from app.lab_profile import LAB_PROFILES


class ExecutionMode(StrEnum):
    SIMULATED = "simulated"
    LOCAL_LAB = "local_lab"


SIMULATION_NOTICE = (
    "SIMULATED ASSESSMENT: results were produced from synthetic response data. "
    "The target was never contacted, so these results do not describe the "
    "security of any real website."
)
LOCAL_LAB_NOTICE = (
    "LOCAL LAB ASSESSMENT: requests were allowed only to one approved, deliberately "
    "vulnerable application on this computer. The results apply to that application "
    "only, not to any other website."
)


_XSS_NOT_EVALUATED = "cross-site scripting, including browser-based XSS (needs a browser)"


def checks_not_evaluated(
    mode: str, *, rules_ran: bool, lab_profile: str | None = None
) -> tuple[str, ...]:
    """Name the checks that a lab report must not appear to cover.

    This follows the stored profile, so older reports keep saying what was checked. Each
    line names what a profile's test does NOT reach: for a profile that ran a test of one
    input, the OTHER inputs; for a profile without that test, the whole check.

    A completed run (``rules_ran``) with a browser XSS profile guarantees the browser
    check actually ran: ``LabXss001Rule`` refuses a run whose browser observation is
    missing, so the assessment could not have reached a completed, evaluated state without
    it. A browser check that was unavailable or failed leaves the run not completed, so
    ``rules_ran`` is False and the branch below reports that the rules did not run. So this
    never claims XSS was evaluated merely because the profile supports a browser.
    """
    if mode != ExecutionMode.LOCAL_LAB:
        return ()
    if not rules_ran:
        return ("all security checks (the rules did not run)",)
    profile = LAB_PROFILES.get(lab_profile or "")
    sqli = profile.sql_injection if profile is not None else None
    xss = profile.browser_xss if profile is not None else None
    if sqli is None:
        sqli_line = "SQL injection (no test input is sent)"
    else:
        parameter, _ = sqli.normal.search
        sqli_line = (
            f"SQL injection in any input other than {parameter} of {sqli.normal.path}"
        )
    if xss is None:
        # An HTTP-only profile runs no browser, so a browser-side sink is untested.
        xss_line = _XSS_NOT_EVALUATED
    else:
        # The browser check ran and covered one input only; every other input is open.
        xss_line = (
            f"cross-site scripting in any input other than {xss.parameter} of {xss.route}"
        )
    return (sqli_line, xss_line)


def notice_for(mode: str) -> str:
    """Return the notice for a stored mode. An unknown mode is an error."""
    return {
        ExecutionMode.SIMULATED: SIMULATION_NOTICE,
        ExecutionMode.LOCAL_LAB: LOCAL_LAB_NOTICE,
    }[ExecutionMode(mode)]
