"""CVSS v3.1 base scores for findings.

A score is a scenario-based estimate with its assumptions, never verified impact on
the target. Other findings are "Not scored" with a reason. CVSS is separate from
Sentinel's own severity, which alone sets the overall risk.

Only vectors are written down. Scores and ratings are always calculated from
them with the formula of the CVSS v3.1 specification, section 7.1:
https://www.first.org/cvss/v3.1/specification-document
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

CVSS_VERSION = "3.1"
_PREFIX = f"CVSS:{CVSS_VERSION}"

# Metric weights of section 7.4, in the order of the standard vector.
_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 6.42, "C": 7.52},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR_WEIGHTS_CHANGED_SCOPE = {"N": 0.85, "L": 0.68, "H": 0.5}


def _parse(vector: str) -> dict[str, str]:
    """Read a base vector; anything but the eight base metrics is refused."""
    prefix, *parts = vector.split("/")
    if prefix != _PREFIX:
        raise ValueError(f"A CVSS vector must start with {_PREFIX}/")
    metrics: dict[str, str] = {}
    for part in parts:
        name, _, value = part.partition(":")
        if value not in _WEIGHTS.get(name, {}):
            raise ValueError(f"Unknown CVSS base metric or value: {part!r}")
        if name in metrics:
            raise ValueError(f"Repeated CVSS metric: {name}")
        metrics[name] = value
    missing = [name for name in _WEIGHTS if name not in metrics]
    if missing:
        raise ValueError(f"Missing CVSS base metrics: {', '.join(missing)}")
    return {name: metrics[name] for name in _WEIGHTS}


def _roundup(value: float) -> float:
    """Round up to one decimal with integers, as in appendix A of the specification."""
    scaled = round(value * 100_000)
    if scaled % 10_000 == 0:
        return scaled / 100_000
    return (scaled // 10_000 + 1) / 10


def _base_score(metrics: dict[str, str]) -> float:
    weight = {name: _WEIGHTS[name][value] for name, value in metrics.items()}
    changed = metrics["S"] == "C"
    if changed:
        weight["PR"] = _PR_WEIGHTS_CHANGED_SCOPE[metrics["PR"]]

    iss = 1 - (1 - weight["C"]) * (1 - weight["I"]) * (1 - weight["A"])
    if changed:
        impact = weight["S"] * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = weight["S"] * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * weight["AV"] * weight["AC"] * weight["PR"] * weight["UI"]
    total = impact + exploitability
    return _roundup(min(1.08 * total if changed else total, 10))


def _rating(score: float) -> str:
    """Name the score on the qualitative scale of section 5."""
    if score == 0:
        return "None"
    if score < 4:
        return "Low"
    if score < 7:
        return "Medium"
    if score < 9:
        return "High"
    return "Critical"


@dataclass(frozen=True, slots=True)
class CvssScore:
    """A base score. Everything else is derived, so it cannot contradict the vector."""

    vector: str
    version: str = field(init=False, default=CVSS_VERSION)
    score: float = field(init=False)
    rating: str = field(init=False)

    def __post_init__(self) -> None:
        metrics = _parse(self.vector)
        score = _base_score(metrics)
        standard_order = "/".join(f"{name}:{value}" for name, value in metrics.items())
        object.__setattr__(self, "vector", f"{_PREFIX}/{standard_order}")
        object.__setattr__(self, "score", score)
        object.__setattr__(self, "rating", _rating(score))


@dataclass(frozen=True, slots=True)
class RuleCvss:
    """The CVSS decision for one rule: an estimated score, or a reason for none."""

    score: CvssScore | None
    note: str


def _estimate(vector: str, assumptions: str) -> RuleCvss:
    return RuleCvss(
        CvssScore(vector),
        f"Scenario-based estimate, not verified impact on this target. {assumptions}",
    )


def _not_scored(reason: str) -> RuleCvss:
    return RuleCvss(None, f"Not scored \u2014 {reason}")


_MISSING_PROTECTION = _not_scored(
    "a missing or weak protective header is not by itself a proven vulnerability, "
    "so there is no impact to rate."
)

# Every detection rule needs an entry here; a test checks this. docs/CVSS.md explains
# each decision. SQL injection needs evidence of privileges and impact first.
RULE_CVSS: dict[str, RuleCvss] = {
    "WEB-TRANSPORT-001": _estimate(
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "Assumes an attacker on the network path who can read and change some of the "
        "traffic. The evidence shows only that the address uses HTTP. A base score also "
        "ignores where the application runs, for example only on this computer.",
    ),
    "WEB-HEADER-001": _MISSING_PROTECTION,
    "WEB-HEADER-002": _MISSING_PROTECTION,
    "WEB-HEADER-003": _MISSING_PROTECTION,
    "WEB-HEADER-004": _MISSING_PROTECTION,
    "WEB-SQLI-001": _not_scored(
        "insufficient evidence to determine CVSS impact. The evidence shows that input "
        "changes a database query, not which data could be read, changed or deleted, or "
        "whether a login is needed."
    ),
    "WEB-XSS-001": _estimate(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "Assumes that no login is needed, that a victim opens a prepared link, and that the "
        "script can read and change some data in the browser. The evidence shows only that "
        "input becomes part of the page.",
    ),
}

# The lab test sends no login, so the reason above would say too little about it.
_LAB_SQLI = _not_scored(
    "insufficient evidence to determine CVSS impact. The test shows that input changes a "
    "database query without a login, not which data could be read, changed or deleted."
)

# In the local lab the payload is observed executing in a real browser, so the generic
# reflection wording above (used for simulated findings) would understate the evidence.
# The vector, and therefore the score and rating, are identical to the simulated case.
_LAB_XSS = _estimate(
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "Assumes that no login is needed, that a victim opens a prepared link, and that the "
    "script can read and change some data in the browser. The evidence shows that a "
    "headless browser observed the injected script execute in the authorized page, not "
    "merely that the input was reflected.",
)


def assess_cvss(
    rule_id: str, classification: str, evidence: Mapping[str, Any] | None = None
) -> RuleCvss:
    """Return the score for a finding, or the reason why it has none.

    A finding without a score is never given 0.0, which would mean "no impact".
    ``evidence`` only selects the explanatory note for a SQL injection or XSS finding
    made in the local lab; it never changes a vector, score, rating or classification.
    """
    if classification == "potential":
        return _not_scored("only confirmed findings can get a score, and this one needs review.")
    if classification != "confirmed":
        return _not_scored("the check was inconclusive.")
    # Simulated findings say True here, and other findings say nothing.
    if rule_id.strip() == "WEB-SQLI-001" and (evidence or {}).get("synthetic") is False:
        return _LAB_SQLI
    # The lab XSS finding is observed executing, not merely reflected; same vector/score.
    if rule_id.strip() == "WEB-XSS-001" and (evidence or {}).get("synthetic") is False:
        return _LAB_XSS
    return RULE_CVSS.get(
        rule_id.strip(), _not_scored("no justified CVSS vector is defined for this rule.")
    )
