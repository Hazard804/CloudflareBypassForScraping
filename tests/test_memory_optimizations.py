"""Memory-footprint improvements: browser startup cleanup, transfer chunking, bound registries."""

import base64
import json
import time

import pytest

import cf_bypasser.browser.pool as pool_mod
import cf_bypasser.core.bypasser as bp
from cf_bypasser.core import challenge
from cf_bypasser.core.mirror import RequestMirror

# conftest swaps pool.launch_chromium for a fake in every non-live test; keep the real one here
# so the startup-tab cleanup hook can be exercised against a scripted browser.
_REAL_LAUNCH_CHROMIUM = pool_mod.launch_chromium


# ---------------------------------------------------------------------------
# Brave launch footprint
# ---------------------------------------------------------------------------

def test_browser_args_disable_unused_background_services():
    args = pool_mod.browser_args("en-US")
    for flag in (
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-sync",
        "--disable-default-apps",
        "--disable-extensions",
        "--disable-component-extensions-with-background-pages",
        "--disable-domain-reliability",
        "--disable-breakpad",
    ):
        assert flag in args
    assert any(a.startswith("--disable-features=") for a in args)


def test_gpu_disable_is_opt_in(monkeypatch):
    monkeypatch.setattr(pool_mod, "BROWSER_DISABLE_GPU", False)
    assert "--disable-gpu" not in pool_mod.browser_args("en-US")
    monkeypatch.setattr(pool_mod, "BROWSER_DISABLE_GPU", True)
    assert "--disable-gpu" in pool_mod.browser_args("en-US")


def test_extra_browser_args_are_passed_through(monkeypatch):
    monkeypatch.setattr(pool_mod, "BROWSER_EXTRA_ARGS", ["--renderer-process-limit=1", "--foo"])
    args = pool_mod.browser_args("en-US")
    assert "--renderer-process-limit=1" in args
    assert "--foo" in args


class _StartupBrowser:
    def __init__(self, targets=None, fail_list=False, fail_close=False):
        self.targets = targets if targets is not None else []
        self.fail_list = fail_list
        self.fail_close = fail_close
        self.closed = []

    def _run_cdp(self, cmd, **kwargs):
        if cmd == "Target.getTargets":
            if self.fail_list:
                raise RuntimeError("boom")
            return {"targetInfos": self.targets}
        if cmd == "Target.closeTarget":
            if self.fail_close:
                raise RuntimeError("boom")
            self.closed.append(kwargs["targetId"])
            return {"success": True}
        raise AssertionError(f"unexpected cdp {cmd}")


def test_close_startup_tabs_only_closes_pages_and_webviews():
    browser = _StartupBrowser([
        {"targetId": "p1", "type": "page"},
        {"targetId": "b1", "type": "background_page"},
        {"targetId": "w1", "type": "webview"},
        {"targetId": "o1", "type": "other"},
    ])
    pool_mod._close_startup_tabs(browser)
    assert browser.closed == ["p1", "w1"]


def test_close_startup_tabs_never_fails_launch():
    pool_mod._close_startup_tabs(_StartupBrowser(fail_list=True))
    pool_mod._close_startup_tabs(_StartupBrowser(
        [{"targetId": "p1", "type": "page"}], fail_close=True))


def test_launch_closes_startup_tab_only_when_headless(monkeypatch):
    calls = []

    def fake_launch(headless, browser_path, user_agent):
        b = _StartupBrowser([{"targetId": "p1", "type": "page"}])
        calls.append(b)
        return b

    monkeypatch.setattr(pool_mod, "_headless_ua", "UA")
    monkeypatch.setattr(pool_mod, "find_brave", lambda explicit=None: "brave")
    monkeypatch.setattr(pool_mod, "_launch", fake_launch)
    monkeypatch.setattr(pool_mod, "_ensure_loopback_bypasses_proxy", lambda: None)

    _REAL_LAUNCH_CHROMIUM(headless=True)
    assert calls[-1].closed == ["p1"]

    calls.clear()
    _REAL_LAUNCH_CHROMIUM(headless=False)
    assert calls[-1].closed == []


class _FakeDriver:
    def __init__(self):
        self.is_running = True
        self.stopped = 0

    def stop(self):
        self.stopped += 1
        self.is_running = False


class _FakeDownloadManager:
    def __init__(self):
        self._tab_missions = {"t": [1]}
        self._flags = {"t": [True]}
        self._waiting_tab = {"t"}


def test_release_driver_caches_drops_dead_browser_registrations():
    from DrissionPage._base.chromium import Chromium
    from DrissionPage._base.driver import BrowserDriver
    from DrissionPage._pages.chromium_tab import ChromiumTab

    browser_id = "test-memory-release-id"
    marker = object()
    browser = type("FakeBrowser", (), {"id": browser_id})()
    d1, d2 = _FakeDriver(), _FakeDriver()
    browser._all_drivers = {"tab": {d1}}
    browser._drivers = {"tab2": d2}
    browser._frames = {"f": "tab"}
    browser._relation = {"tab": "opener"}
    browser._dl_mgr = _FakeDownloadManager()
    tab = type("FakeTab", (), {"_browser": browser})()
    BrowserDriver.BROWSERS[browser_id] = marker
    Chromium._BROWSERS[browser_id] = marker
    ChromiumTab._TABS["test-memory-tab"] = tab
    try:
        pool_mod._release_driver_caches(browser)
        assert browser_id not in BrowserDriver.BROWSERS
        assert browser_id not in Chromium._BROWSERS
        assert "test-memory-tab" not in ChromiumTab._TABS
        assert d1.stopped == 1 and d2.stopped == 1
        assert browser._all_drivers == {} and browser._drivers == {}
        assert browser._frames == {} and browser._relation == {}
        assert browser._dl_mgr._tab_missions == {}
        assert browser._dl_mgr._waiting_tab == set()
    finally:
        BrowserDriver.BROWSERS.pop(browser_id, None)
        Chromium._BROWSERS.pop(browser_id, None)
        ChromiumTab._TABS.pop("test-memory-tab", None)


# ---------------------------------------------------------------------------
# Chunked page transfers
# ---------------------------------------------------------------------------

PAYLOAD = bytes(range(256)) * (5 * 1024)  # 1.25 MB


class ChunkedTab:
    """Simulates the page-side transfer helpers with a real byte payload."""

    def __init__(self, response_payload=PAYLOAD, fail_at=None):
        self.response_payload = response_payload
        self.fail_at = fail_at
        self.calls = []
        self.cleared = 0
        self.upload_parts = []
        self.upload_init = 0
        self.request_args = None

    def run_js(self, script, *args, **kwargs):
        self.calls.append((script, args))
        if script == challenge._FETCH_JS:
            return json.dumps({
                "status": 200, "type": "application/octet-stream",
                "url": "https://x.com/a", "pending": True,
                "size": len(self.response_payload),
            })
        if script == challenge._READ_TRANSFER_CHUNK_JS:
            offset, size = args
            if self.fail_at is not None and offset >= self.fail_at:
                return ""
            return base64.b64encode(self.response_payload[offset:offset + size]).decode()
        if script == challenge._CLEAR_TRANSFER_JS:
            self.cleared += 1
            return True
        if script == challenge._UPLOAD_INIT_JS:
            self.upload_parts = []
            self.upload_init += 1
            return True
        if script == challenge._UPLOAD_CHUNK_JS:
            self.upload_parts.append(base64.b64decode(args[0]))
            return sum(len(p) for p in self.upload_parts)
        if script == challenge._REQUEST_JS:
            self.request_args = args
            return json.dumps({
                "status": 201, "type": "application/json", "url": "https://x.com/a",
                "redirected": False, "headers": {"x-up": "1"},
                "pending": True, "size": len(self.response_payload),
            })
        raise AssertionError(f"unexpected script {script[:60]}")


def test_fetch_in_page_reads_pending_body_in_chunks():
    tab = ChunkedTab()
    out = challenge.fetch_in_page(tab, "https://x.com/a", max_bytes=10 * 1024 * 1024)
    assert out["body"] == PAYLOAD
    assert out["status_code"] == 200
    reads = [c for c in tab.calls if c[0] == challenge._READ_TRANSFER_CHUNK_JS]
    assert len(reads) == 2  # 2 chunks of 1 MiB
    assert tab.cleared >= 1


def test_fetch_in_page_short_read_raises_and_clears():
    tab = ChunkedTab(fail_at=challenge.TRANSFER_CHUNK_BYTES)
    with pytest.raises(ValueError, match="transfer ended early"):
        challenge.fetch_in_page(tab, "https://x.com/a", max_bytes=10 * 1024 * 1024)
    assert tab.cleared >= 1


def test_request_in_page_chunks_large_upload_and_download():
    tab = ChunkedTab()
    request_body = b"<upload>" * (200 * 1024)  # > 1 MiB
    out = challenge.request_in_page(tab, "post", "https://x.com/a", {"X-Test": "1"},
                                    request_body, max_bytes=10 * 1024 * 1024)
    assert b"".join(tab.upload_parts) == request_body
    assert tab.upload_init == 1
    args = tab.request_args
    assert args[3] == "" and args[6] is True  # payload empty, useUpload True
    assert out["body"] == PAYLOAD
    assert out["status_code"] == 201
    assert out["headers"] == {"x-up": "1"}
    assert tab.cleared >= 1


def test_request_in_page_small_upload_stays_inline():
    tab = ChunkedTab(response_payload=b"tiny")
    tab.run_js = lambda script, *args, **kwargs: (
        json.dumps({"status": 200, "type": "text/plain", "url": "https://x.com/a",
                    "redirected": False, "headers": {}, "body": base64.b64encode(b"tiny").decode()})
        if script == challenge._REQUEST_JS else (tab.calls.append((script, args)) or
                                                 json.dumps({"status": 200}))
    )
    out = challenge.request_in_page(tab, "GET", "https://x.com/a", {}, b"abc", max_bytes=100)
    assert out["body"] == b"tiny"
    # inline path never stages upload chunks
    assert tab.upload_init == 0


# ---------------------------------------------------------------------------
# HTML settle uses in-page length polling
# ---------------------------------------------------------------------------

class _Waiter:
    def doc_loaded(self, *a, **k):
        return True


class _SettleTab:
    def __init__(self, lengths, html_final="<html>final</html>"):
        self.lengths = list(lengths)
        self.html_calls = 0
        self.length_calls = 0
        self.wait = _Waiter()
        self._final = html_final

    @property
    def html(self):
        self.html_calls += 1
        return self._final

    def run_js(self, script, *a, **k):
        i = min(self.length_calls, len(self.lengths) - 1)
        self.length_calls += 1
        return f"cfb:{self.lengths[i]}"


def test_stable_html_polls_length_in_page_and_reads_html_once(monkeypatch):
    monkeypatch.setattr(challenge, "HTML_SETTLE_POLL_SECONDS", 0.001)
    monkeypatch.setattr(challenge, "HTML_SETTLE_STABLE_ROUNDS", 2)
    monkeypatch.setattr(challenge, "HTML_SETTLE_MAX_SECONDS", 5)
    tab = _SettleTab([10, 20, 30, 30, 30])
    assert challenge.stable_html(tab) == "<html>final</html>"
    assert tab.html_calls == 1
    assert tab.length_calls == 5  # initial + growth + two confirming stable rounds


def test_html_length_helper_ignores_non_prefixed_results():
    class T:
        def run_js(self, script, *a, **k):
            return 200

    assert challenge._html_length_in_page(T()) is None


# ---------------------------------------------------------------------------
# Bound registries / session cleanup
# ---------------------------------------------------------------------------

def test_inflight_lock_registry_is_emptied_when_unused():
    import asyncio

    async def scenario():
        bp._inflight_locks.clear()
        async with bp._inflight("host-a"):
            registry = bp.per_loop(bp._inflight_locks, dict)
            assert "host-a" in registry

            async def waiter():
                async with bp._inflight("host-a"):
                    return "second"

            task = asyncio.create_task(waiter())
            await asyncio.sleep(0)  # waiter is now queued behind the held lock
            assert registry["host-a"][1] == 2
        assert await task == "second"
        assert bp._inflight_locks == {}
        async with bp._inflight("host-b"):
            pass
        assert bp._inflight_locks == {}

    asyncio.run(scenario())


class _Pool:
    size = 2


class _FakeBypasser:
    pool = _Pool()

    def __init__(self):
        self.closed_sessions = []

    async def close_browser_session(self, session):
        self.closed_sessions.append(session)
        session.closed = True


class _FakeSession:
    def __init__(self):
        self.closed = False

    async def close(self):
        self.closed = True


def test_clear_sessions_closes_everything_but_keeps_mirror_usable():
    import asyncio

    async def scenario():
        bypasser = _FakeBypasser()
        mirror = RequestMirror(bypasser)
        http_session = _FakeSession()
        pinned = _FakeSession()
        mirror.session_cache["host:no-proxy:safari"] = http_session
        mirror.pinned_sessions["host|s"] = (pinned, time.time())
        await mirror.clear_sessions()
        assert http_session.closed and pinned.closed
        assert mirror.session_cache == {} and mirror.pinned_sessions == {}
        assert bypasser.closed_sessions == [pinned]
        assert mirror._closing is False

    asyncio.run(scenario())


def test_cleanup_marks_closing_and_clears():
    import asyncio

    async def scenario():
        bypasser = _FakeBypasser()
        mirror = RequestMirror(bypasser)
        http_session = _FakeSession()
        mirror.session_cache["h"] = http_session
        await mirror.cleanup()
        assert http_session.closed
        assert mirror._closing is True

    asyncio.run(scenario())
