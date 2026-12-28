"""The only code that drives a headless browser against the local lab.

It exists solely to observe one fixed DOM XSS check that cannot be seen over HTTP: the
payload is rendered by the single-page application and is confirmed only if its code runs
in the browser. The browser is confined to the one authorized loopback origin by several
independent layers (resolver block, proxy disabled, request interception); none is
treated as an absolute sandbox. Playwright is imported lazily, so a normal install that
never selects the browser profile never loads it.

Only a fixed signal leaves this module. No DOM, page text, screenshot or payload is kept.
This is separate from the HTTP scanner (``lab_transport``) and never touches it.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import sys
from urllib.parse import quote, urlsplit

from app.browser_probes import (
    BrowserXssEvidence,
    BrowserXssObservation,
    judge_browser_xss,
    url_within_origin,
)
from app.lab import LAB_HOST, LabAuthorizationSession, LabOrigin
from app.lab_profile import BrowserXssTest

from .contracts import ReconErrorCode, ReconnaissanceTransportError
from .lab_transport import _uninterrupted

BROWSER_TIMEOUT_SECONDS = 10.0
_BINDING = "__xssSentinel"


class BrowserUnavailableError(Exception):
    """Playwright or its Chromium build is not installed. A controlled refusal follows."""


@dataclass(frozen=True, slots=True)
class DriveResult:
    """What one browser run saw. ``blocked_url`` is the first non-lab request, if any."""

    executed: bool = False
    returned_marker: str | None = field(default=None, repr=False)
    frame_authorized: bool = False
    reflected: bool = False
    blocked_url: str | None = None


# A driver takes (origin, test, marker, timeout) and returns what the browser saw.
XssDriver = Callable[[LabOrigin, BrowserXssTest, str, float], Awaitable[DriveResult]]


def _target_url(origin: LabOrigin, test: BrowserXssTest, marker: str) -> str:
    """The one URL the browser may open: the lab origin, the fixed route, the payload."""
    payload = test.render(marker)
    return f"{origin.url}/{test.route}?{test.parameter}={quote(payload, safe='')}"


class BrowserXssProbe:
    """Run one browser XSS check. ``driver`` is injected in tests; real runs use Playwright."""

    def __init__(
        self,
        driver: XssDriver | None = None,
        *,
        timeout: float = BROWSER_TIMEOUT_SECONDS,
    ) -> None:
        self._driver = driver
        self._timeout = timeout

    async def observe(
        self, session: LabAuthorizationSession, test: BrowserXssTest, *, run_marker: str
    ) -> BrowserXssObservation:
        # The approval must still be valid before any browser activity begins.
        session.check()
        if session.origin.port <= 0:
            raise ReconnaissanceTransportError(ReconErrorCode.UNSAFE_DESTINATION)
        driver = self._driver or _playwright_driver
        try:
            result = await driver(session.origin, test, run_marker, self._timeout)
        except BrowserUnavailableError:
            # Controlled refusal: the run fails cleanly instead of crashing.
            raise ReconnaissanceTransportError(ReconErrorCode.LAB_UNREACHABLE) from None
        if result.blocked_url is not None:
            # Any request outside the authorized origin stops the run.
            raise ReconnaissanceTransportError(ReconErrorCode.UNSAFE_DESTINATION)
        evidence = BrowserXssEvidence(
            expected_marker=run_marker,
            executed=result.executed,
            returned_marker=result.returned_marker,
            frame_authorized=result.frame_authorized,
            reflected=result.reflected,
        )
        probe_result, signal = judge_browser_xss(evidence)
        return BrowserXssObservation(
            path=test.route,
            parameter=test.parameter,
            result=probe_result,
            signal=signal,
        )

    @staticmethod
    def is_available() -> bool:
        """True only if Playwright imports AND the full Chromium build used by the default
        headless launch is present on disk.

        This is a pure import plus a filesystem check: it starts no Playwright driver,
        launches no browser and makes no network request, so it is safe to call from the
        request path, even inside the event loop. A host that has the Playwright package
        but no installed Chrome Headless Shell returns False, so the start-time pre-flight
        refuses cleanly instead of letting the run fail later at launch.
        """
        try:
            import playwright  # noqa: F401
        except Exception:
            return False
        return _production_launch_executable() is not None


def _scrubbed_env() -> dict[str, str]:
    """A copy of the environment with every proxy variable removed, so the browser uses
    no ambient proxy."""
    drop = {
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY",
        "http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy",
    }
    return {k: v for k, v in os.environ.items() if k not in drop}


def _chromium_launch_args(host: str = LAB_HOST) -> list[str]:
    """The exact flags every headless launch uses to confine the browser to ``host``."""
    return [
        f"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE {host}",
        "--proxy-server=direct://",
        "--no-proxy-server",
        "--proxy-bypass-list=<-loopback>",
        "--disable-background-networking",
    ]


def _browsers_root() -> Path | None:
    """The directory Playwright keeps its browser builds in, honoring its env override.

    No driver is started and the browser is not launched; this only reads configuration
    and the filesystem.
    """
    override = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
    if override == "0":
        try:
            import playwright
        except Exception:
            return None
        return Path(playwright.__file__).parent / "driver" / "package" / ".local-browsers"
    if override:
        return Path(override)
    if sys.platform.startswith("win"):
        base = os.environ.get("LOCALAPPDATA")
        return Path(base) / "ms-playwright" if base else None
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "ms-playwright"
    return Path.home() / ".cache" / "ms-playwright"


def _required_shell_revision() -> str | None:
    """The chrome-headless-shell build revision this Playwright needs, from its bundled
    browsers.json, or None if it cannot be read.

    The shell is the executable the default boolean-headless launch actually uses (see
    ``_production_launch_executable``), so its revision — not the full chromium one — is
    what we resolve against.
    """
    try:
        import playwright

        data = json.loads(
            (
                Path(playwright.__file__).parent
                / "driver"
                / "package"
                / "browsers.json"
            ).read_text(encoding="utf-8")
        )
    except Exception:
        return None
    for browser in data.get("browsers", []):
        if browser.get("name") == "chromium-headless-shell":
            revision = browser.get("revision")
            return str(revision) if revision is not None else None
    return None


def _production_launch_executable() -> Path | None:
    """The executable our production ``chromium.launch(headless=True)`` actually runs, if
    it is installed, else None.

    Verified empirically against Playwright 1.66.1 with ``DEBUG=pw:browser``: a boolean
    ``headless=True`` launch with no channel runs the **Chrome Headless Shell**
    (``chromium_headless_shell-<rev>/chrome-headless-shell-*/chrome-headless-shell[.exe]``),
    NOT the full chromium build that ``chromium.executable_path`` reports. So the shell is
    what this check requires. Pure filesystem: no driver, browser or network.
    """
    root = _browsers_root()
    if root is None or not root.is_dir():
        return None
    revision = _required_shell_revision()
    if revision is not None:
        build_dirs = [root / f"chromium_headless_shell-{revision}"]
    else:
        build_dirs = sorted(root.glob("chromium_headless_shell-*"))
    name = (
        "chrome-headless-shell.exe"
        if sys.platform.startswith("win")
        else "chrome-headless-shell"
    )
    for build in build_dirs:
        if not build.is_dir():
            continue
        for candidate in sorted(build.glob(f"chrome-headless-shell-*/{name}")):
            if candidate.exists():
                return candidate
    return None


def _make_ws_guard(
    host: str, port: int, blocked: dict[str, str | None]
) -> Callable[[object], Awaitable[None]]:
    """Build the WebSocket route handler the production launch registers.

    The fixed scenario needs no WebSocket, so every one is denied: the handler never calls
    ``connect_to_server`` (the server is never contacted) and closes the socket. A
    non-origin attempt is recorded as a confinement violation that fails the run, like a
    non-origin HTTP request; a same-origin one is refused without failing the run.
    """

    async def on_ws(ws):  # type: ignore[no-untyped-def]
        if (
            ws_request_decision(ws.url, host, port) == "violation"
            and blocked["url"] is None
        ):
            blocked["url"] = ws.url
        await ws.close()

    return on_ws


def ws_request_decision(url: str, host: str, port: int) -> str:
    """Decide what to do with a browser WebSocket attempt.

    The fixed lab XSS scenario needs no WebSocket, so every one is denied. A same-origin
    ``ws(s)://host:port`` is refused without failing the run (``"deny"``); anything else
    is a confinement violation that fails the run (``"violation"``), mirroring the HTTP
    guard. A non-ws scheme or an unparseable URL is treated as a violation.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        return "violation"
    if parts.scheme not in ("ws", "wss"):
        return "violation"
    if parts.hostname != host:
        return "violation"
    try:
        effective_port = parts.port
    except ValueError:
        return "violation"
    if effective_port is None:
        effective_port = 443 if parts.scheme == "wss" else 80
    return "deny" if effective_port == port else "violation"


async def _playwright_driver(
    origin: LabOrigin, test: BrowserXssTest, marker: str, timeout: float
) -> DriveResult:
    """Drive real headless Chromium. Imported lazily; never loaded on a normal install.

    This path is exercised only by the opt-in ``@pytest.mark.browser`` test, which needs a
    real Chromium build; the rest of the suite injects a driver instead.
    """
    try:
        from playwright.async_api import async_playwright
    except Exception as exc:  # ImportError, or a broken install
        raise BrowserUnavailableError(str(exc)) from exc

    url = _target_url(origin, test, marker)
    fired: dict[str, str | None] = {"marker": None, "frame": None}
    blocked: dict[str, str | None] = {"url": None}

    def allowed(candidate: str) -> bool:
        return url_within_origin(candidate, "http", LAB_HOST, origin.port)

    manager = async_playwright()
    try:
        pw = await manager.__aenter__()
    except Exception as exc:
        raise BrowserUnavailableError(str(exc)) from exc

    browser = context = None

    async def shutdown() -> None:
        if context is not None:
            await context.close()
        if browser is not None:
            await browser.close()
        await manager.__aexit__(None, None, None)

    try:
        try:
            browser = await pw.chromium.launch(
                headless=True,
                env=_scrubbed_env(),
                args=_chromium_launch_args(),
            )
        except Exception as exc:
            raise BrowserUnavailableError(str(exc)) from exc

        context = await browser.new_context(service_workers="block")
        context.set_default_timeout(timeout * 1000)

        async def guard(route, request):  # type: ignore[no-untyped-def]
            if allowed(request.url):
                await route.continue_()
            else:
                if blocked["url"] is None:
                    blocked["url"] = request.url
                await route.abort()

        await context.route("**/*", guard)

        # Registered before the page exists, so no WebSocket can open ahead of the guard.
        await context.route_web_socket(
            "**/*", _make_ws_guard(LAB_HOST, origin.port, blocked)
        )

        async def on_fired(value: object) -> None:
            fired["marker"] = str(value) if value is not None else None

        await context.expose_function(_BINDING, on_fired)
        page = await context.new_page()

        async with asyncio.timeout(timeout):
            try:
                await page.goto(url, wait_until="load")
            except Exception:
                # A blocked navigation or a timeout leaves the result as not executed.
                pass
            # Give the SPA a moment to render and run the payload.
            for _ in range(20):
                if fired["marker"] is not None:
                    fired["frame"] = page.main_frame.url
                    break
                await asyncio.sleep(0.25)

        return DriveResult(
            executed=fired["marker"] is not None,
            returned_marker=fired["marker"],
            frame_authorized=bool(fired["frame"] and allowed(fired["frame"])),
            reflected=False,
            blocked_url=blocked["url"],
        )
    finally:
        await _uninterrupted(shutdown())
