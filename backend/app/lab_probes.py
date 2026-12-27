"""Decide what the replies to the fixed SQL injection test show.

The lab transport passes each reply in. Only product numbers and "a SQL syntax error
was reported" are read from it, and only a fixed signal leaves this module. This is
separate from ``simulated_probes``, whose synthetic pages never enter a lab result.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from html import unescape
import json
import re

# The database driver of Juice Shop puts SQLITE_ERROR before the message of SQLite.
# Both must be there, so a general "database error" page does not count.
_SYNTAX_ERROR = re.compile(
    r'SQLITE_ERROR: (?:near "[^"\r\n]{1,80}": syntax error|unrecognized token: ")'
)


class LabProbeResult(StrEnum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    NEGATIVE = "negative"
    INCONCLUSIVE = "inconclusive"


class LabSignal(StrEnum):
    ERROR_AND_DIFFERENCE = "lab_sql_error_and_repeated_difference"
    ERROR_ONLY = "lab_sql_error_only"
    DIFFERENCE_ONLY = "lab_repeated_difference_only"
    NO_INFLUENCE = "lab_input_has_no_influence"
    NORMAL_UNREADABLE = "lab_normal_search_not_usable"
    NORMAL_UNSTABLE = "lab_normal_search_unstable"
    NORMAL_EMPTY = "lab_normal_search_empty"
    UNREADABLE = "lab_test_reply_not_usable"
    UNCLEAR = "lab_replies_without_a_pattern"


@dataclass(frozen=True, slots=True)
class SearchReply:
    """What one reply contained. ``products`` is None if it was not a result list."""

    products: tuple[int, ...] | None = field(default=None, repr=False)
    sql_error: bool = False


@dataclass(frozen=True, slots=True)
class LabSqlObservation:
    path: str
    parameter: str
    result: LabProbeResult
    signal: LabSignal


Verdict = tuple[LabProbeResult, LabSignal]


def read_search_reply(
    status_code: int, content_type: str | None, body: bytes
) -> SearchReply:
    """Read a product list from a 200 reply, or a SQL syntax error from a 5xx reply."""
    is_json = (content_type or "").split(";")[0].strip().lower() == "application/json"
    try:
        text = body.decode("utf-8")
        value = json.loads(text) if is_json else None
    except (ValueError, RecursionError):
        return SearchReply()
    if status_code == 200:
        return SearchReply(products=_product_ids(value))
    if 500 <= status_code <= 599:
        message = _error_message(value) if is_json else unescape(text)
        return SearchReply(sql_error=_SYNTAX_ERROR.search(message) is not None)
    return SearchReply()


def _product_ids(value: object) -> tuple[int, ...] | None:
    products = value.get("data") if isinstance(value, dict) else None
    if not isinstance(products, list):
        return None
    ids = [item.get("id") if isinstance(item, dict) else None for item in products]
    if any(type(number) is not int for number in ids):
        return None
    return tuple(sorted(ids))


def _error_message(value: object) -> str:
    error = value.get("error") if isinstance(value, dict) else None
    message = error.get("message") if isinstance(error, dict) else error
    return message if isinstance(message, str) else ""


def check_normal_search(first: SearchReply, repeat: SearchReply) -> Verdict | None:
    """Return why the test cannot start, or None if the normal search is usable."""
    if first.products is None or repeat.products is None:
        return LabProbeResult.INCONCLUSIVE, LabSignal.NORMAL_UNREADABLE
    if first.products != repeat.products:
        return LabProbeResult.INCONCLUSIVE, LabSignal.NORMAL_UNSTABLE
    if not first.products:
        return LabProbeResult.INCONCLUSIVE, LabSignal.NORMAL_EMPTY
    return None


def judge_test(
    normal: SearchReply,
    quote: SearchReply,
    pairs: Sequence[tuple[SearchReply, SearchReply]],
) -> Verdict:
    """Compare the test replies with a normal search that ``check_normal_search`` passed.

    An error alone never confirms anything: every true/false pair must also behave
    exactly as a changed query would, and there must be at least two pairs.
    """
    difference = len(pairs) >= 2 and all(
        true.products == normal.products and false.products == ()
        for true, false in pairs
    )
    if quote.sql_error:
        if difference:
            return LabProbeResult.CONFIRMED, LabSignal.ERROR_AND_DIFFERENCE
        return LabProbeResult.POTENTIAL, LabSignal.ERROR_ONLY
    if difference:
        return LabProbeResult.POTENTIAL, LabSignal.DIFFERENCE_ONLY
    products = {quote.products, *(reply.products for pair in pairs for reply in pair)}
    if None in products:
        return LabProbeResult.INCONCLUSIVE, LabSignal.UNREADABLE
    # Input that is only text gives the same result for every test search.
    if len(pairs) < 2 or len(products) != 1:
        return LabProbeResult.INCONCLUSIVE, LabSignal.UNCLEAR
    return LabProbeResult.NEGATIVE, LabSignal.NO_INFLUENCE
