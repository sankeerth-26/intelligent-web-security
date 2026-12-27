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

    This follows the stored profile, so older reports keep saying what was checked.
    """
    if mode != ExecutionMode.LOCAL_LAB:
        return ()
    if not rules_ran:
        return ("all security checks (the rules did not run)",)
    profile = LAB_PROFILES.get(lab_profile or "")
    test = profile.sql_injection if profile is not None else None
    if test is None:
        return ("SQL injection (no test input is sent)", _XSS_NOT_EVALUATED)
    parameter, _ = test.normal.search
    return (
        f"SQL injection in any input other than {parameter} of {test.normal.path}",
        _XSS_NOT_EVALUATED,
    )


def notice_for(mode: str) -> str:
    """Return the notice for a stored mode. An unknown mode is an error."""
    return {
        ExecutionMode.SIMULATED: SIMULATION_NOTICE,
        ExecutionMode.LOCAL_LAB: LOCAL_LAB_NOTICE,
    }[ExecutionMode(mode)]
