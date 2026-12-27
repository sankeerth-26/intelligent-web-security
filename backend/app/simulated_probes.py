"""Turn synthetic page text into signals for the SQL injection and XSS rules.

Nothing here sends, renders or executes anything. A fixture holds page text that
was written by hand for a reserved ``.test`` host. The analysers read that text
in memory and return only fixed signals and the parameter name; the text itself
is never stored, logged or returned by the API.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from html.parser import HTMLParser
import re

MAX_TEXT_LENGTH = 64 * 1024
_PARAMETER_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")

# The harmless input that a reflection fixture pretends to have submitted. It
# closes a quoted attribute and opens an element that no browser knows.
XSS_MARKER = "sentinelprobe"
XSS_PROBE_INPUT = f"\"'><{XSS_MARKER}>"

_HTML_CONTENT_TYPES = frozenset({"text/html", "application/xhtml+xml"})
# Browsers never run markup in these. Other types, such as SVG, XML or a missing
# type, can run scripts, so they are neither safe nor proof.
_INERT_CONTENT_TYPES = frozenset(
    {"application/json", "text/css", "text/csv", "text/plain"}
)

# Each expression needs the wording of one database product's error message, so
# a page that only mentions "SQL error" does not match.
_SQL_ERROR_SIGNATURES = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"you have an error in your sql syntax.{0,80}(?:mysql|mariadb)",
        r"postgresql(?: query failed)?: error|unterminated quoted string at or near",
        r"sqlite3?\.(?:operationalerror|exception)|near \"[^\"]{0,40}\": syntax error",
        r"unclosed quotation mark after the character string",
        r"\bora-0(?:0933|1756|0921)\b",
    )
)


def _check_input(parameter: str, *texts: str | None) -> None:
    if not isinstance(parameter, str) or not _PARAMETER_NAME.fullmatch(parameter):
        raise ValueError("Fixture parameter name is invalid.")
    for text in texts:
        if text is not None and (
            not isinstance(text, str) or len(text) > MAX_TEXT_LENGTH
        ):
            raise ValueError("Fixture text is invalid or too long.")


# --- fixtures (written by hand, held in memory only) ---------------------------


@dataclass(frozen=True, slots=True)
class SqlInjectionFixture:
    """Synthetic pages for one parameter. ``None`` means no page was provided."""

    parameter: str
    baseline: str | None = field(default=None, repr=False)
    baseline_repeat: str | None = field(default=None, repr=False)
    quote_page: str | None = field(default=None, repr=False)
    true_page: str | None = field(default=None, repr=False)
    false_page: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        _check_input(
            self.parameter,
            self.baseline,
            self.baseline_repeat,
            self.quote_page,
            self.true_page,
            self.false_page,
        )


@dataclass(frozen=True, slots=True)
class ReflectionFixture:
    """A synthetic page before and after ``XSS_PROBE_INPUT`` was submitted."""

    parameter: str
    baseline: str | None = field(default=None, repr=False)
    page: str | None = field(default=None, repr=False)
    content_type: str = "text/html"

    def __post_init__(self) -> None:
        _check_input(self.parameter, self.baseline, self.page, self.content_type)


@dataclass(frozen=True, slots=True)
class ProbeFixture:
    sql_injection: tuple[SqlInjectionFixture, ...] = ()
    reflection: tuple[ReflectionFixture, ...] = ()


# --- signals (the only output) -------------------------------------------------


class ProbeResult(StrEnum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    NEGATIVE = "negative"
    INCONCLUSIVE = "inconclusive"


class ProbeSignal(StrEnum):
    # SQL injection
    ERROR_AND_DIFFERENCE = "database_error_and_true_false_difference"
    ERROR_ONLY = "database_error_only"
    DIFFERENCE_ONLY = "true_false_difference_only"
    NO_INFLUENCE = "input_has_no_influence"
    UNSTABLE_BASELINE = "normal_page_is_unstable"
    UNCLEAR_DIFFERENCE = "pages_differ_without_a_pattern"
    # Cross-site scripting
    REFLECTED_ELEMENT = "unescaped_as_page_markup"
    REFLECTED_ATTRIBUTE = "unescaped_in_a_tag"
    REFLECTED_SCRIPT = "unescaped_inside_a_script"
    REFLECTED_UNCLEAR = "unescaped_in_an_unclear_context"
    ENCODED = "reflected_but_encoded"
    NOT_REFLECTED = "not_reflected"
    NOT_HTML = "response_is_not_html"
    MARKER_IN_BASELINE = "marker_already_in_normal_page"
    # Both
    MISSING_PAGES = "synthetic_pages_missing"


@dataclass(frozen=True, slots=True)
class ProbeObservation:
    parameter: str
    result: ProbeResult
    signal: ProbeSignal


@dataclass(frozen=True, slots=True)
class ProbeEvidence:
    """An empty tuple means that no parameter was tested, not that all passed."""

    sql_injection: tuple[ProbeObservation, ...] = ()
    reflection: tuple[ProbeObservation, ...] = ()


def analyse_fixture(fixture: ProbeFixture) -> ProbeEvidence:
    return ProbeEvidence(
        sql_injection=tuple(
            _observe(item, _analyse_sql_injection) for item in fixture.sql_injection
        ),
        reflection=tuple(
            _observe(item, _analyse_reflection) for item in fixture.reflection
        ),
    )


def _observe(item, analyse: Callable) -> ProbeObservation:
    result, signal = analyse(item)
    return ProbeObservation(item.parameter, result, signal)


# --- SQL injection --------------------------------------------------------------


def _normalize(text: str) -> str:
    return " ".join(text.split())


def _has_sql_error(text: str) -> bool:
    return any(pattern.search(text) for pattern in _SQL_ERROR_SIGNATURES)


def _analyse_sql_injection(
    fixture: SqlInjectionFixture,
) -> tuple[ProbeResult, ProbeSignal]:
    if fixture.baseline is None or fixture.baseline_repeat is None:
        return ProbeResult.INCONCLUSIVE, ProbeSignal.MISSING_PAGES
    baseline = _normalize(fixture.baseline)
    if baseline != _normalize(fixture.baseline_repeat):
        return ProbeResult.INCONCLUSIVE, ProbeSignal.UNSTABLE_BASELINE

    # An error that the normal page also shows was not caused by the input.
    error = (
        fixture.quote_page is not None
        and _has_sql_error(_normalize(fixture.quote_page))
        and not _has_sql_error(baseline)
    )
    both_conditions = fixture.true_page is not None and fixture.false_page is not None
    true_page = _normalize(fixture.true_page or "")
    false_page = _normalize(fixture.false_page or "")
    # A true condition must leave the page as it was, and a false one change it.
    difference = both_conditions and true_page == baseline != false_page

    if error and difference:
        return ProbeResult.CONFIRMED, ProbeSignal.ERROR_AND_DIFFERENCE
    if error:
        return ProbeResult.POTENTIAL, ProbeSignal.ERROR_ONLY
    if difference:
        return ProbeResult.POTENTIAL, ProbeSignal.DIFFERENCE_ONLY
    if fixture.quote_page is None or not both_conditions:
        return ProbeResult.INCONCLUSIVE, ProbeSignal.MISSING_PAGES
    # Input that is only data gives the same page for all three inputs. A quote that
    # changes the page on its own, such as a general error, is not a clean result.
    if not true_page == false_page == _normalize(fixture.quote_page):
        return ProbeResult.INCONCLUSIVE, ProbeSignal.UNCLEAR_DIFFERENCE
    return ProbeResult.NEGATIVE, ProbeSignal.NO_INFLUENCE


# --- cross-site scripting ---------------------------------------------------------

# Browsers treat the content of these elements as text, or do not show it as
# normal markup. Leaving them needs a closing tag that the probe does not test.
_INERT_ELEMENTS = frozenset(
    {
        "iframe", "noembed", "noframes", "noscript", "style", "template",
        "textarea", "title", "xmp",
    }
)  # fmt: skip
_URL_ATTRIBUTES = frozenset({"action", "formaction", "href", "src", "srcdoc"})
_UNESCAPED_PROBE = re.compile(r"(?<!\\)" + re.escape(XSS_PROBE_INPUT))

_SIGNALS_BY_SEVERITY = (
    ProbeSignal.REFLECTED_ELEMENT,
    ProbeSignal.REFLECTED_ATTRIBUTE,
    ProbeSignal.REFLECTED_SCRIPT,
    ProbeSignal.REFLECTED_UNCLEAR,
    ProbeSignal.ENCODED,
)


class _ReflectionParser(HTMLParser):
    """Record every context in which the marker appears. Nothing is executed."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.signals: set[ProbeSignal] = set()
        self._inert: list[str] = []
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == XSS_MARKER:
            self.signals.add(
                ProbeSignal.REFLECTED_UNCLEAR
                if self._inert
                else ProbeSignal.REFLECTED_ELEMENT
            )
        for name, value in attrs:
            if XSS_MARKER in name:
                # The input left the attribute value and became tag syntax.
                self.signals.add(
                    ProbeSignal.REFLECTED_UNCLEAR
                    if self._inert
                    else ProbeSignal.REFLECTED_ATTRIBUTE
                )
            elif value is not None and XSS_MARKER in value:
                risky = name.startswith("on") or name in _URL_ATTRIBUTES
                self.signals.add(
                    ProbeSignal.REFLECTED_UNCLEAR if risky else ProbeSignal.ENCODED
                )
        if tag == "script":
            self._in_script = True
        elif tag in _INERT_ELEMENTS:
            self._inert.append(tag)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # HTML ignores the slash on these elements, so they stay open.
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False
        elif tag in self._inert:
            self._inert.remove(tag)

    def handle_data(self, data: str) -> None:
        if XSS_MARKER not in data:
            return
        if self._in_script:
            match = _UNESCAPED_PROBE.search(data)
            # Neither quote ends a template literal, so that case stays unclear.
            if match and data.count("`", 0, match.start()) % 2 == 0:
                self.signals.add(ProbeSignal.REFLECTED_SCRIPT)
            else:
                self.signals.add(ProbeSignal.REFLECTED_UNCLEAR)
        else:
            self.signals.add(ProbeSignal.ENCODED)

    def handle_comment(self, data: str) -> None:
        if XSS_MARKER in data:
            self.signals.add(ProbeSignal.REFLECTED_UNCLEAR)

    handle_decl = handle_comment
    handle_pi = handle_comment
    unknown_decl = handle_comment


def _analyse_reflection(
    fixture: ReflectionFixture,
) -> tuple[ProbeResult, ProbeSignal]:
    if fixture.baseline is None or fixture.page is None:
        return ProbeResult.INCONCLUSIVE, ProbeSignal.MISSING_PAGES
    if XSS_MARKER in fixture.baseline.lower():
        return ProbeResult.INCONCLUSIVE, ProbeSignal.MARKER_IN_BASELINE
    if XSS_MARKER not in fixture.page.lower():
        return ProbeResult.NEGATIVE, ProbeSignal.NOT_REFLECTED
    content_type = fixture.content_type.split(";")[0].strip().lower()
    if content_type in _INERT_CONTENT_TYPES:
        return ProbeResult.NEGATIVE, ProbeSignal.NOT_HTML

    parser = _ReflectionParser()
    parser.feed(fixture.page)
    parser.close()
    # An unescaped tag that the parser could not place, such as a cut-off page,
    # must not be taken for encoded output.
    if f"<{XSS_MARKER}" in fixture.page.lower() and parser.signals <= {
        ProbeSignal.ENCODED
    }:
        parser.signals.add(ProbeSignal.REFLECTED_UNCLEAR)

    signal = next(
        (item for item in _SIGNALS_BY_SEVERITY if item in parser.signals),
        ProbeSignal.REFLECTED_UNCLEAR,
    )
    if signal is ProbeSignal.ENCODED:
        return ProbeResult.NEGATIVE, signal
    if (
        signal is ProbeSignal.REFLECTED_UNCLEAR
        or content_type not in _HTML_CONTENT_TYPES
    ):
        return ProbeResult.POTENTIAL, ProbeSignal.REFLECTED_UNCLEAR
    return ProbeResult.CONFIRMED, signal
