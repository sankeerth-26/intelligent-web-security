"""Fixed request lists for local lab applications.

A profile is code, never input: no API, setting or database value can add a path or
a test input. A setting only chooses between the profiles below. The default one reads
two public pages. The SQL injection profile also sends fixed test input to one search
field. A profile cannot express a body, another method or any other kind of input.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
import json
import re
from urllib.parse import quote

_PATH = re.compile(r"/(?:[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*(?:/(?!$)|$))*")
_VERSION = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}(?:-[a-z0-9.]{1,20})?")
_PARAMETER = re.compile(r"[a-z]{1,20}")
# One plain word, optionally followed by one quote or by one comparison of two digits.
# Such a comparison can only keep or remove results of the normal search. Nothing else
# fits: no UNION, comment, second statement, function or name of a table.
_SEARCH_INPUT = re.compile(r"[a-z]{1,20}(?:'|%' AND '[0-9]%'='[0-9])?")


@dataclass(frozen=True, slots=True)
class ProfileRequest:
    """One GET request. ``search`` is an optional parameter with its fixed input."""

    name: str
    path: str
    accept: str
    search: tuple[str, str] | None = None

    def __post_init__(self) -> None:
        if not _PATH.fullmatch(self.path):
            raise ValueError("A profile path must be a plain absolute path.")
        if self.search is not None:
            parameter, value = self.search
            if not _PARAMETER.fullmatch(parameter) or not _SEARCH_INPUT.fullmatch(value):
                raise ValueError("A profile search input must have an approved form.")

    @property
    def target(self) -> str:
        """The path as it is sent, with an encoded query string if there is one."""
        if self.search is None:
            return self.path
        parameter, value = self.search
        return f"{self.path}?{parameter}={quote(value, safe='')}"

    @property
    def description(self) -> str:
        """The request as the operator sees it before approving, input not encoded."""
        if self.search is None:
            return f"GET {self.path}"
        parameter, value = self.search
        return f"GET {self.path}?{parameter}={value} ({self.name})"


@dataclass(frozen=True, slots=True)
class SqlInjectionTest:
    """The fixed searches of one test. The test is non-destructive, not read-only:
    a database error can change the challenge state of the application.
    """

    normal: ProfileRequest
    normal_repeat: ProfileRequest
    quote: ProfileRequest
    pairs: tuple[tuple[ProfileRequest, ProfileRequest], ...]

    @property
    def requests(self) -> tuple[ProfileRequest, ...]:
        tests = (request for pair in self.pairs for request in pair)
        return (self.normal, self.normal_repeat, self.quote, *tests)


@dataclass(frozen=True, slots=True)
class LabProfile:
    """The complete list of requests for one application.

    ``read_version`` returns the version from the identity reply, or None if the
    application is not the expected one. ``page_marker`` must be in the page.
    A profile with test input must also name the versions it supports.
    """

    profile_id: str
    application: str
    identity: ProfileRequest
    page: ProfileRequest
    page_marker: str
    read_version: Callable[[bytes], str | None]
    supported_versions: frozenset[str] | None = None
    sql_injection: SqlInjectionTest | None = None

    def __post_init__(self) -> None:
        if self.sql_injection is not None and not self.supported_versions:
            raise ValueError("A profile with test input must name supported versions.")

    @property
    def requests(self) -> tuple[ProfileRequest, ...]:
        tests = self.sql_injection.requests if self.sql_injection is not None else ()
        return (self.identity, self.page, *tests)

    def supports(self, version: str) -> bool:
        return self.supported_versions is None or version in self.supported_versions


def _juice_shop_version(body: bytes) -> str | None:
    try:
        version = json.loads(body)["version"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    if isinstance(version, str) and _VERSION.fullmatch(version):
        return version
    return None


# Used with a running Juice Shop 20.5.0; see docs/LAB_ASSESSMENT.md.
JUICE_SHOP = LabProfile(
    profile_id="juice-shop-1",
    application="OWASP Juice Shop",
    identity=ProfileRequest(
        "identity", "/rest/admin/application-version", "application/json"
    ),
    page=ProfileRequest("page", "/", "text/html"),
    page_marker="<title>OWASP Juice Shop</title>",
    read_version=_juice_shop_version,
)


def _product_search(name: str, value: str) -> ProfileRequest:
    return ProfileRequest(
        name, "/rest/products/search", "application/json", search=("q", value)
    )


# Written from the source code of Juice Shop v20.5.0, but not yet used with a running
# copy; see docs/LAB_ASSESSMENT.md. The input becomes part of a LIKE '%...%' pattern.
JUICE_SHOP_SQLI = replace(
    JUICE_SHOP,
    profile_id="juice-shop-sqli-1",
    supported_versions=frozenset({"20.5.0"}),
    sql_injection=SqlInjectionTest(
        normal=_product_search("normal search", "apple"),
        normal_repeat=_product_search("normal search, repeated", "apple"),
        quote=_product_search("test input: one quote", "apple'"),
        pairs=(
            (
                _product_search("test input: true", "apple%' AND '1%'='1"),
                _product_search("test input: false", "apple%' AND '1%'='2"),
            ),
            (
                _product_search("test input: true, repeated", "apple%' AND '7%'='7"),
                _product_search("test input: false, repeated", "apple%' AND '7%'='8"),
            ),
        ),
    ),
)

DEFAULT_LAB_PROFILE = JUICE_SHOP.profile_id
LAB_PROFILES = {profile.profile_id: profile for profile in (JUICE_SHOP, JUICE_SHOP_SQLI)}
