"""Keep credentials and secrets in target URLs out of storage, replies and reports.

New URLs are checked by ``check_new_url`` before they are stored. Everything that
is shown goes through ``mask_url``, ``redact_url`` or ``mask_path``, because
targets stored before that check existed may hold anything.

All of them share one way to split a URL. It works on the text, because browsers
and pydantic accept forms that ``urlsplit`` does not split, such as
``https:\\\\user:pass@host/``. Doubt is always resolved by hiding or rejecting.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
import unicodedata
from urllib.parse import unquote

from pydantic import AnyUrl, TypeAdapter

REDACTED = "[redacted]"

_url_adapter = TypeAdapter(AnyUrl)

# The generic pattern of RFC 3986, with backslashes read as slashes. It matches
# every text, so there is no unhandled case.
_URL = re.compile(
    r"(?P<scheme>[a-z][a-z0-9+.-]*:)?(?P<slashes>[\\/]*)(?P<authority>[^\\/?#]*)"
    r"(?P<path>[^?#]*)(?:\?(?P<query>[^#]*))?(?:#(?P<fragment>.*))?",
    re.IGNORECASE | re.DOTALL,
)
# Parsers drop control characters at the start, and tabs and line breaks anywhere.
_DROPPED_BY_PARSERS = re.compile(r"^[\x00-\x20]+|[\t\r\n]")
_AMBIGUOUS_CHARACTERS = re.compile(r"[\x00-\x20\x7f\\]")
_MAX_DECODING_ROUNDS = 5


@dataclass(frozen=True, slots=True)
class _Parts:
    start: str
    userinfo: str | None
    host: str
    path: str
    query: str | None
    fragment: str | None


def _split(url: str) -> _Parts | None:
    """Split a URL, or return None if a real parser sees more secrets than this."""
    match = _URL.fullmatch(_DROPPED_BY_PARSERS.sub("", url))
    userinfo, at, host = match["authority"].rpartition("@")
    parts = _Parts(
        start=(match["scheme"] or "") + match["slashes"],
        userinfo=userinfo if at else None,
        host=host,
        path=match["path"],
        query=match["query"],
        fragment=match["fragment"],
    )
    try:
        parsed = _url_adapter.validate_python(url)
    except ValueError:
        return parts
    if (
        ((parsed.username or parsed.password) and parts.userinfo is None)
        or (parsed.query and parts.query is None)
        or (parsed.fragment and parts.fragment is None)
    ):
        return None
    return parts


def _decode(text: str) -> str | None:
    """Undo repeated percent-encoding, or return None if it does not end."""
    for _ in range(_MAX_DECODING_ROUNDS):
        decoded = unquote(text)
        if decoded == text:
            return text
        text = decoded
    return None


# --- new URLs --------------------------------------------------------------------

# Found anywhere in a name after letter case and punctuation are removed, so
# "X-Amz-Signature", "client_secret" and "accessToken" all match.
_SENSITIVE_PARTS = (
    "token", "password", "passwd", "passphrase", "passcode", "pwd", "secret",
    "apikey", "accesskey", "privatekey", "signingkey", "encryptionkey",
    "subscriptionkey", "authkey", "authorization", "authorisation", "signature",
    "credential", "sessionid", "sessid", "bearer", "jwt", "hmac",
)  # fmt: skip
# Too short for that: "sig" is part of "design" and "auth" is part of "author".
_SENSITIVE_WORDS = frozenset(
    {"auth", "oauth", "pass", "pw", "sig", "sign", "sid", "otp", "session"}
)
# Common as a second word, for example "sort_key".
_SENSITIVE_NAMES = frozenset({"key"})

_VALUE_MARK = re.compile(r"[=:]")
_SEPARATOR = re.compile(r"[&;?#,|/\\]")
_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_NESTED_USERINFO = re.compile(r"[\\/]{2}[^\\/?#]*@")
# Values that are secrets under any name: a JSON Web Token or a bearer token.
_SECRET_VALUE = re.compile(
    r"\beyJ[\w-]+\.[\w-]+\.|\bbearer[\s+]+[\w.~+/=-]{16}", re.IGNORECASE
)


def _is_sensitive_name(name: str) -> bool:
    collapsed = "".join(char for char in name if char.isalnum()).casefold()
    return (
        collapsed in _SENSITIVE_NAMES
        or any(part in collapsed for part in _SENSITIVE_PARTS)
        or any(word.lower() in _SENSITIVE_WORDS for word in _WORD.findall(name))
    )


def _names(text: str, decoded: str) -> list[str]:
    """Return every text that some program may read as the name of a value."""
    # The usual reading: split first, then decode each name.
    names = [
        _decode(item.partition("=")[0]) or ""
        for item in text.split("&")
        if "=" in item
    ]
    # The text in front of each "=" or ":", back to the nearest separator. This finds
    # "a=1;token=x" and a nested "next=/login?token=x". Punctuation at the end is
    # skipped, so "token/=x" does not look like an empty name.
    for chunk in _VALUE_MARK.split(decoded)[:-1]:
        end = len(chunk)
        while end and not chunk[end - 1].isalnum():
            end -= 1
        names.append(_SEPARATOR.split(chunk[:end])[-1])
    return names


def contains_secret(text: str) -> bool:
    """Return True if a path, query or fragment holds something named as a secret."""
    decoded = _decode(text)
    if decoded is None:
        return True
    decoded = unicodedata.normalize("NFKC", decoded)
    return (
        _NESTED_USERINFO.search(decoded) is not None
        or _SECRET_VALUE.search(decoded) is not None
        or any(_is_sensitive_name(name) for name in _names(text, decoded))
    )


def check_new_url(url: str) -> None:
    """Raise ValueError if a URL must not be stored. The message has no input."""
    parts = _split(url)
    if parts is None or parts.userinfo is not None:
        raise ValueError("must not contain a username or password")
    if _AMBIGUOUS_CHARACTERS.search(url):
        raise ValueError("must not contain spaces, backslashes or control characters")
    # Checked one by one, so that a path such as "/tokens/list" is not read as
    # part of the first query name.
    if any(map(contains_secret, (parts.path, parts.query or "", parts.fragment or ""))):
        raise ValueError(
            "must not contain passwords, tokens, keys or signatures. "
            "Remove them and save again"
        )


# --- display ---------------------------------------------------------------------

# A name is shown only if it looks like one. "?c2VjcmV0" and "?c2VjcmV0==" are
# values without a name.
_PARAMETER = re.compile(r"([a-z][a-z0-9_.\-\[\]]{0,31})=(?!=*$)", re.IGNORECASE)
_PLAIN_START = re.compile(r"[\w.~-]*")


def mask_url(url: str) -> str:
    """Return a target URL for display. Markers show where something is hidden."""
    return _mask(url, mark_removed=True)


def redact_url(url: str) -> str:
    """Return a target URL for a report, without credentials and fragment."""
    return _mask(url, mark_removed=False)


def _mask(url: str, *, mark_removed: bool) -> str:
    parts = _split(url)
    if parts is None:
        return REDACTED
    text = parts.start
    if parts.userinfo is not None and mark_removed:
        text += f"{REDACTED}@"
    text += parts.host + mask_path(parts.path)
    if parts.query:
        # Every value is hidden. A list of names would miss unknown ones.
        text += "?" + "&".join(map(_mask_parameter, parts.query.split("&")))
    if parts.fragment and mark_removed:
        text += f"#{REDACTED}"
    return text


def _mask_parameter(item: str) -> str:
    match = _PARAMETER.match(item)
    return f"{match[1]}={REDACTED}" if match else REDACTED


def mask_path(path: str) -> str:
    """Hide credentials and ``name=value`` parts inside a URL path.

    Ordinary segments stay. The path ends at the first value, because a value may
    itself contain slashes.
    """
    shown: list[str] = []
    for segment in path.split("/"):
        decoded = _decode(segment)
        nested_authority = len(shown) > 1 and shown[-1] == ""
        if decoded is None:
            shown.append(REDACTED)
        elif "@" in decoded and (nested_authority or ":" in decoded or "\\" in decoded):
            shown.append(REDACTED)
        elif "=" in decoded:
            shown.append(_PLAIN_START.match(segment)[0] + REDACTED)
            break
        else:
            shown.append(segment)
    return "/".join(shown)
