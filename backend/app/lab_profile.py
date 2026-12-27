"""Fixed request lists for local lab applications.

A profile is code, never input: no API, setting or database value can add a path.
This checkpoint contains no active probes. The requests below read public pages
only, and a profile cannot express a query string, a body or another method.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import json
import re

_PATH = re.compile(r"/(?:[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*(?:/(?!$)|$))*")
_VERSION = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}(?:-[a-z0-9.]{1,20})?")


@dataclass(frozen=True, slots=True)
class ProfileRequest:
    """One GET request without a query string."""

    name: str
    path: str
    accept: str

    def __post_init__(self) -> None:
        if not _PATH.fullmatch(self.path):
            raise ValueError("A profile path must be a plain absolute path.")


@dataclass(frozen=True, slots=True)
class LabProfile:
    """The complete list of requests for one application.

    ``read_version`` returns the version from the identity reply, or None if the
    application is not the expected one. ``page_marker`` must be in the page.
    """

    profile_id: str
    application: str
    identity: ProfileRequest
    page: ProfileRequest
    page_marker: str
    read_version: Callable[[bytes], str | None]

    @property
    def requests(self) -> tuple[ProfileRequest, ...]:
        return (self.identity, self.page)


def _juice_shop_version(body: bytes) -> str | None:
    try:
        version = json.loads(body)["version"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    if isinstance(version, str) and _VERSION.fullmatch(version):
        return version
    return None


# Compared with the source code of Juice Shop v20.5.0, but not yet with a
# running copy; see docs/LAB_ASSESSMENT.md.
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
