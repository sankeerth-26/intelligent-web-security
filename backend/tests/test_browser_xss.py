"""Browser-observed XSS for the local lab profile ``juice-shop-xss-1``.

Every test here runs WITHOUT a real browser: a fake driver is injected, so the probe's
judgement, the loopback guard and the rule mapping are checked deterministically. The one
test that needs a real Chromium is skipped unless Playwright is installed.
"""

from __future__ import annotations

import sys

import pytest

import app.reconnaissance.browser_transport as bt
from app.browser_probes import (
    BrowserXssEvidence,
    BrowserXssObservation,
    LabXssProbeResult,
    LabXssSignal,
    judge_browser_xss,
    url_within_origin,
)
from app.lab import LAB_HOST, LabOrigin
from app.lab_profile import JUICE_SHOP_XSS
from app.reconnaissance.browser_transport import (
    BrowserUnavailableError,
    BrowserXssProbe,
    DriveResult,
    _target_url,
    ws_request_decision,
)
from app.reconnaissance.contracts import ReconErrorCode, ReconnaissanceTransportError
from app.vulnerability_detection import FindingStatus, LabXss001Rule

MARKER = "0123456789abcdef0123456789abcdef"
TEST = JUICE_SHOP_XSS.browser_xss


class _FakeSession:
    """Minimal stand-in: the probe only needs ``origin`` and ``check()``."""

    def __init__(self, port: int = 3000, *, valid: bool = True) -> None:
        self.origin = LabOrigin(port)
        self._valid = valid

    def check(self) -> None:
        if not self._valid:
            raise RuntimeError("approval is no longer valid")


# --- pure judgement ---------------------------------------------------------------------


def _ev(**kw) -> BrowserXssEvidence:
    base = dict(expected_marker=MARKER)
    base.update(kw)
    return BrowserXssEvidence(**base)


def test_execution_with_matching_marker_in_authorized_frame_is_confirmed():
    verdict = judge_browser_xss(
        _ev(executed=True, returned_marker=MARKER, frame_authorized=True)
    )
    assert verdict == (LabXssProbeResult.CONFIRMED, LabXssSignal.EXECUTED_WITH_MARKER)


def test_reflection_without_execution_is_inconclusive_not_confirmed():
    verdict = judge_browser_xss(_ev(executed=False, reflected=True))
    assert verdict == (
        LabXssProbeResult.INCONCLUSIVE,
        LabXssSignal.REFLECTED_NOT_EXECUTED,
    )


def test_marker_mismatch_is_inconclusive():
    verdict = judge_browser_xss(
        _ev(executed=True, returned_marker="deadbeef", frame_authorized=True)
    )
    assert verdict == (LabXssProbeResult.INCONCLUSIVE, LabXssSignal.MARKER_MISMATCH)


def test_execution_outside_authorized_frame_is_inconclusive():
    verdict = judge_browser_xss(
        _ev(executed=True, returned_marker=MARKER, frame_authorized=False)
    )
    assert verdict == (LabXssProbeResult.INCONCLUSIVE, LabXssSignal.WRONG_FRAME)


def test_nothing_observed_is_negative():
    verdict = judge_browser_xss(_ev())
    assert verdict == (LabXssProbeResult.NEGATIVE, LabXssSignal.NO_REFLECTION)


# --- loopback-only URL guard ------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("http://127.0.0.1:3000/", True),
        ("http://127.0.0.1:3000/#/search?q=x", True),
        ("http://127.0.0.1:4000/", False),  # wrong port
        ("http://localhost:3000/", False),  # not the literal loopback IP
        ("http://127.0.0.2:3000/", False),  # alternate loopback
        ("http://0.0.0.0:3000/", False),
        ("http://[::1]:3000/", False),  # IPv6 loopback
        ("https://127.0.0.1:3000/", False),  # wrong scheme
        ("http://evil.test/", False),
        ("http://127.0.0.1.evil.test:3000/", False),
    ],
)
def test_url_within_origin(url, allowed):
    assert url_within_origin(url, "http", LAB_HOST, 3000) is allowed


def test_target_url_is_built_from_origin_and_fixed_payload():
    origin = LabOrigin(3000)
    url = _target_url(origin, TEST, MARKER)
    assert url.startswith("http://127.0.0.1:3000/#/search?q=")
    assert MARKER in url  # the marker travels inside the (encoded) payload
    assert "<iframe" not in url  # payload is percent-encoded, not raw


# --- WebSocket denial (browser-originated channel) --------------------------------------


@pytest.mark.parametrize(
    ("url", "decision"),
    [
        ("ws://127.0.0.1:3000/socket.io/", "deny"),  # same origin: denied, not fatal
        ("wss://127.0.0.1:3000/live", "deny"),
        ("ws://127.0.0.1:4000/", "violation"),  # other loopback port
        ("ws://127.0.0.2:3000/", "violation"),  # other loopback host
        ("ws://evil.test:3000/", "violation"),  # external host
        ("http://127.0.0.1:3000/", "violation"),  # not a ws scheme at all
        ("not a url", "violation"),
    ],
)
def test_ws_request_decision(url, decision):
    assert ws_request_decision(url, LAB_HOST, 3000) == decision


# --- Chromium executable availability (not just the package) ----------------------------


def test_is_available_false_without_a_browser_build(tmp_path, monkeypatch):
    # Point the browsers root at an empty directory: even where the Playwright package
    # imports, no installed headless-shell build means the capability is unavailable.
    monkeypatch.setattr(bt, "_browsers_root", lambda: tmp_path)
    assert BrowserXssProbe.is_available() is False


def test_production_launch_executable_none_when_absent(tmp_path, monkeypatch):
    monkeypatch.setattr(bt, "_browsers_root", lambda: tmp_path)
    assert bt._production_launch_executable() is None


def _make_fake_shell_build(root, revision: str = "1260"):
    """Create the chrome-headless-shell layout that headless=True actually launches."""
    build = root / f"chromium_headless_shell-{revision}"
    name = (
        "chrome-headless-shell.exe"
        if sys.platform.startswith("win")
        else "chrome-headless-shell"
    )
    exe = build / f"chrome-headless-shell-{sys.platform}" / name
    exe.parent.mkdir(parents=True)
    exe.write_text("")
    return exe


def test_production_launch_executable_found_for_the_required_build(tmp_path, monkeypatch):
    monkeypatch.setattr(bt, "_browsers_root", lambda: tmp_path)
    monkeypatch.setattr(bt, "_required_shell_revision", lambda: "1260")
    exe = _make_fake_shell_build(tmp_path)
    assert bt._production_launch_executable() == exe


def test_is_available_true_only_for_the_shell_not_the_full_chromium(tmp_path, monkeypatch):
    # A host with ONLY the full chromium build (no headless shell) is still unavailable,
    # because headless=True launches the shell. This guards against the earlier mistake.
    monkeypatch.setattr(bt, "_browsers_root", lambda: tmp_path)
    monkeypatch.setattr(bt, "_required_shell_revision", lambda: "1260")
    full = tmp_path / "chromium-1260" / "chrome-win64" / "chrome.exe"
    full.parent.mkdir(parents=True)
    full.write_text("")
    assert bt._production_launch_executable() is None  # shell missing → unavailable
    _make_fake_shell_build(tmp_path)  # now add the shell
    assert bt._production_launch_executable() is not None


# --- the ACTUAL registered WebSocket handler (not just the pure helper) -----------------


class _FakeWsRoute:
    """Stands in for Playwright's WebSocketRoute: records close/connect, carries a url."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.closed = False
        self.connected = False

    async def close(self) -> None:
        self.closed = True

    async def connect_to_server(self):  # pragma: no cover - must never be called
        self.connected = True
        raise AssertionError("the WebSocket guard must not contact the server")


@pytest.mark.asyncio
async def test_ws_guard_denies_same_origin_without_failing_run():
    blocked = {"url": None}
    guard = bt._make_ws_guard(LAB_HOST, 3000, blocked)
    route = _FakeWsRoute("ws://127.0.0.1:3000/socket.io/")
    await guard(route)
    assert route.closed is True  # the socket is denied (closed)
    assert route.connected is False  # the server was never contacted
    assert blocked["url"] is None  # same-origin WS does not fail the run


@pytest.mark.asyncio
async def test_ws_guard_records_non_origin_attempt_as_violation():
    blocked = {"url": None}
    guard = bt._make_ws_guard(LAB_HOST, 3000, blocked)
    route = _FakeWsRoute("ws://evil.test:9999/")
    await guard(route)
    assert route.closed is True
    assert route.connected is False
    assert blocked["url"] == "ws://evil.test:9999/"  # non-origin WS fails the run


# --- probe.observe with an injected (fake) driver ---------------------------------------


async def _run(driver) -> BrowserXssObservation:
    probe = BrowserXssProbe(driver=driver)
    return await probe.observe(_FakeSession(), TEST, run_marker=MARKER)


@pytest.mark.asyncio
async def test_probe_confirms_on_executed_marker():
    async def driver(origin, test, marker, timeout) -> DriveResult:
        return DriveResult(executed=True, returned_marker=marker, frame_authorized=True)

    obs = await _run(driver)
    assert obs.result is LabXssProbeResult.CONFIRMED
    assert obs.path == "#/search"
    assert obs.parameter == "q"


@pytest.mark.asyncio
async def test_probe_reflection_only_is_inconclusive():
    async def driver(origin, test, marker, timeout) -> DriveResult:
        return DriveResult(executed=False, reflected=True)

    obs = await _run(driver)
    assert obs.result is LabXssProbeResult.INCONCLUSIVE
    assert obs.signal is LabXssSignal.REFLECTED_NOT_EXECUTED


@pytest.mark.asyncio
async def test_probe_blocked_request_fails_the_run():
    async def driver(origin, test, marker, timeout) -> DriveResult:
        return DriveResult(executed=False, blocked_url="http://evil.test/x")

    with pytest.raises(ReconnaissanceTransportError) as exc:
        await _run(driver)
    assert exc.value.code is ReconErrorCode.UNSAFE_DESTINATION


@pytest.mark.asyncio
async def test_probe_browser_unavailable_is_controlled_refusal():
    async def driver(origin, test, marker, timeout) -> DriveResult:
        raise BrowserUnavailableError("playwright not installed")

    with pytest.raises(ReconnaissanceTransportError) as exc:
        await _run(driver)
    assert exc.value.code is ReconErrorCode.LAB_UNREACHABLE


@pytest.mark.asyncio
async def test_probe_checks_approval_before_browser_activity():
    launched = False

    async def driver(origin, test, marker, timeout) -> DriveResult:
        nonlocal launched
        launched = True
        return DriveResult(executed=True, returned_marker=marker, frame_authorized=True)

    session = _FakeSession(valid=False)  # approval no longer valid
    probe = BrowserXssProbe(driver=driver)
    with pytest.raises(Exception):
        await probe.observe(session, TEST, run_marker=MARKER)
    assert launched is False  # the browser is never driven once approval is gone


# --- rule mapping -----------------------------------------------------------------------


class _Evidence:
    target_scheme = "http"
    target_hostname = LAB_HOST
    target_port = 3000


def _rule(result: LabXssProbeResult):
    obs = BrowserXssObservation(
        path="#/search",
        parameter="q",
        result=result,
        signal=LabXssSignal.EXECUTED_WITH_MARKER,
    )
    return LabXss001Rule(lambda: obs).evaluate(_Evidence())


def test_rule_confirmed_execution_is_a_high_confirmed_xss_finding():
    finding = _rule(LabXssProbeResult.CONFIRMED)
    assert finding.rule_id == "WEB-XSS-001"
    assert finding.category == "cross_site_scripting"
    assert finding.status is FindingStatus.CONFIRMED_OBSERVATION
    assert finding.evidence["signal"] == LabXssSignal.EXECUTED_WITH_MARKER.value
    assert finding.evidence["synthetic"] is False


def test_rule_inconclusive_is_not_confirmed():
    finding = _rule(LabXssProbeResult.INCONCLUSIVE)
    assert finding.status is FindingStatus.INSUFFICIENT_EVIDENCE


def test_rule_negative_yields_no_finding():
    assert _rule(LabXssProbeResult.NEGATIVE) is None


def test_rule_without_a_result_never_looks_clean():
    with pytest.raises(RuntimeError):
        LabXss001Rule(lambda: None).evaluate(_Evidence())


# --- real browser (opt-in) --------------------------------------------------------------


@pytest.mark.skipif(
    not BrowserXssProbe.is_available(),
    reason="Chromium runtime is not installed; the real-browser smoke test needs it",
)
@pytest.mark.asyncio
async def test_real_browser_launches_blank_page_and_tears_down():
    # Offline smoke test: launch headless Chromium with the project's ACTUAL flags, open
    # only about:blank, and confirm a clean startup and teardown. It contacts no network
    # target, opens no WebSocket and sends no payload. The supervised run against a live
    # Juice Shop is a separate, explicitly authorized step and is not performed here.
    from playwright.async_api import async_playwright

    requested = {"url": None}
    ws_seen = {"url": None}
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            headless=True, env=bt._scrubbed_env(), args=bt._chromium_launch_args()
        )
        try:
            context = await browser.new_context(service_workers="block")

            async def guard(route, request):  # type: ignore[no-untyped-def]
                if requested["url"] is None:
                    requested["url"] = request.url
                await route.abort()

            await context.route("**/*", guard)

            async def on_ws(ws):  # type: ignore[no-untyped-def]
                ws_seen["url"] = ws.url
                await ws.close()

            await context.route_web_socket("**/*", on_ws)
            page = await context.new_page()
            await page.goto("about:blank", wait_until="load")

            assert page.url == "about:blank"
            assert requested["url"] is None  # an empty page makes no network request
            assert ws_seen["url"] is None  # and opens no WebSocket
            await context.close()
        finally:
            await browser.close()
