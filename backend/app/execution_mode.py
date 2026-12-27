"""How an assessment gets its evidence. The mode is stored with each assessment."""

from __future__ import annotations

from enum import StrEnum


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


# No lab profile sends test input yet. When one does, decide this per profile, so
# that older reports keep saying what was really checked.
_LAB_NOT_EVALUATED = (
    "SQL injection (no test input is sent)",
    "cross-site scripting, including browser-based XSS (needs a browser)",
)


def checks_not_evaluated(mode: str, *, rules_ran: bool) -> tuple[str, ...]:
    """Name the checks that a lab report must not appear to cover."""
    if mode != ExecutionMode.LOCAL_LAB:
        return ()
    if not rules_ran:
        return ("all security checks (the rules did not run)",)
    return _LAB_NOT_EVALUATED


def notice_for(mode: str) -> str:
    """Return the notice for a stored mode. An unknown mode is an error."""
    return {
        ExecutionMode.SIMULATED: SIMULATION_NOTICE,
        ExecutionMode.LOCAL_LAB: LOCAL_LAB_NOTICE,
    }[ExecutionMode(mode)]
