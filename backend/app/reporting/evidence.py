"""Explain stored finding evidence in plain words.

Stored evidence is limited to short fixed values, so the wording lives here and
is added when a report or the findings list is read.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

_SIGNAL_TEXT = {
    # SQL injection
    "database_error_and_true_false_difference": (
        "A quote character caused a database error, and a true and a false condition "
        "returned different pages."
    ),
    "database_error_only": (
        "A quote character caused a database error. No true/false difference was seen, "
        "so the input may not reach the query in a usable way."
    ),
    "true_false_difference_only": (
        "A true and a false condition returned different pages, but no database error "
        "was seen. The page may also filter on this input for a normal reason."
    ),
    "normal_page_is_unstable": (
        "The normal page changed between two identical requests, so differences "
        "cannot be linked to the input."
    ),
    "pages_differ_without_a_pattern": (
        "The pages changed with the input, but not in a way that shows how it is used."
    ),
    # SQL injection in the local lab
    "lab_sql_error_and_repeated_difference": (
        "A quote character caused a SQL syntax error. In two separate pairs of searches, "
        "a true condition returned the normal results and a false one returned none."
    ),
    "lab_sql_error_only": (
        "A quote character caused a SQL syntax error, but the true and false conditions "
        "did not both behave as a changed query would. This is not proof."
    ),
    "lab_repeated_difference_only": (
        "In two separate pairs of searches, a true condition returned the normal results "
        "and a false one returned none, but no SQL syntax error was recognized."
    ),
    "lab_normal_search_not_usable": (
        "The normal search did not return a readable result list, so no test input was sent."
    ),
    "lab_normal_search_unstable": (
        "Two identical normal searches returned different results, so no test input was sent."
    ),
    "lab_normal_search_empty": (
        "The normal search returned no results, so no test input was sent."
    ),
    "lab_test_reply_not_usable": (
        "At least one reply to the test input could not be read, so there is no result."
    ),
    "lab_replies_without_a_pattern": (
        "The results changed with the test input, but not in a way that shows how it is used."
    ),
    # Cross-site scripting
    "unescaped_as_page_markup": (
        "The test marker came back unescaped and became an element of the page."
    ),
    "unescaped_in_a_tag": (
        "The test marker came back unescaped and left the attribute it was placed in."
    ),
    "unescaped_inside_a_script": (
        "The test marker came back unescaped inside a script."
    ),
    "unescaped_in_an_unclear_context": (
        "The test marker came back in a place where it may or may not run, such as a "
        "comment, a link address or a text field."
    ),
    "marker_already_in_normal_page": (
        "The normal page already contained the test marker, so a reflection cannot be "
        "recognized."
    ),
    # Both
    "synthetic_pages_missing": (
        "Some of the synthetic pages needed for this check were not provided."
    ),
}

_HEADER_TEXT = {
    "missing": "was missing",
    "missing_enforced": "was missing or only in report-only mode",
    "missing_max_age": "had no max-age value",
    "max_age_zero": "had a max-age of zero, which turns it off",
    "invalid_directive": "had a value that browsers ignore",
    "malformed_or_invalid": "had no directive that browsers recognize",
    "conflicting_duplicate_headers": "was sent with conflicting values",
    "missing_framing_protection": "did not stop other sites from framing the page",
}

_REASON_TEXT = {
    "no_synthetic_pages": (
        "This simulated target has no synthetic pages for this check, so it was not run."
    ),
    "headers_unavailable": "The response headers were not collected.",
    "contradictory_transport_evidence": "The scheme, port and TLS details disagree.",
    "redirect_response": "Seen on a redirect, which often omits headers.",
    "non_success_response": "Seen on an error page, which often omits headers.",
}


def describe_evidence(evidence: Mapping[str, Any] | None) -> str | None:
    """Return a short explanation, or None if the evidence has no known values."""
    if not evidence:
        return None
    parts: list[str] = []

    signal = _lookup(_SIGNAL_TEXT, evidence.get("signal"))
    if signal:
        name = evidence.get("parameter")
        # Names such as "token" are removed before evidence is stored.
        parts.append(
            f"Parameter {name}: {signal}"
            if isinstance(name, str)
            else f"A parameter with a withheld name: {signal}"
        )
        if evidence.get("csp_enforced") is True:
            parts.append(
                "A Content-Security-Policy is set and may limit the effect, but it does "
                "not remove the weakness."
            )

    header = _lookup(_HEADER_TEXT, evidence.get("status"))
    if header:
        name = evidence.get("header_name")
        label = f"{name} header" if isinstance(name, str) else "header"
        parts.append(f"The {label} {header}.")
    reason = _lookup(_REASON_TEXT, evidence.get("reason"))
    if reason:
        parts.append(reason)
    if evidence.get("target_scheme") == "http":
        parts.append("The target address uses HTTP without encryption.")
    if parts and evidence.get("synthetic") is True:
        parts.append("This comes from synthetic pages, not from a real website.")
    return " ".join(parts) or None


def _lookup(table: Mapping[str, str], value: object) -> str | None:
    return table.get(value) if isinstance(value, str) else None
