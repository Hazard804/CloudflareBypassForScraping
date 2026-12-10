"""Pinned browser sessions: keep one solved tab across requests.

Some sites bind a short-lived token to the browser instance that asked for it, so the follow-up
request has to come from the same tab (1080's client-state challenge does exactly that). These
tests cover the registry: reuse, per-key isolation, cap eviction, idle sweeping, tab loss.
"""

import asyncio

import pytest

from cf_bypasser.core.mirror import BrowserMirrorError, RequestMirror

DATA = {
    "status_code": 200,
    "content_type": "application/json",
    "url": "https://site.test/api/x",
    "redirected": False,
    "headers": {"content-type": "application/json"},
    "body": b'{"ok": true}',
    "cookies": {"__Host-sid": "s1"},
    "user_agent": "UA/1",
}

HEADERS = {
    "x-hostname": "site.test",
    "x-mirror-mode": "browser",
    "x-mirror-session": "login-1",
    "x-mirror-return-cookies": "1",
    "cookie": "a=1; b=2",
    "content-type": "application/json",
    "x-csrftoken": "csrf",
}


class FakePool:
    """Sync-in-async stand-in for BrowserPool: pinned work runs inline."""

    def __init__(self, size=2):
        self.size = size

    async def run(self, fn, *args):
        return fn(*args)


class FakePinnedSession:
    def __init__(self, data, fail_first=False):
        self.data = data
        self.requests = []
        self.closed = False
        self._fail_first = fail_first

    def request(self, method, url, headers, body, max_bytes):
        if self._fail_first:
            self._fail_first = False
            raise RuntimeError("pinned tab is gone")
        self.requests.append((method, url))
        return dict(self.data)

    def close(self):
        self.closed = True


class FakePinnedBypasser:
    def __init__(self, data=None, fail_first=False, size=2):
        self.pool = FakePool(size=size)
        self.data = data or DATA
        self.fail_first = fail_first
        self.opened = []
        self.closed = []

    async def open_browser_session(self, *, proxy, origin_url, cookies):
        session = FakePinnedSession(self.data, fail_first=self.fail_first)
        self.fail_first = False
        self.opened.append((origin_url, dict(cookies), session))
        return session, ""

    async def close_browser_session(self, session):
        session.close()
        self.closed.append(session)

    async def browser_request(self, **kwargs):  # unused by pinned tests
        raise AssertionError("pinned mode must not use the stateless path")


def make_mirror(data=None, fail_first=False, size=2):
    bypasser = FakePinnedBypasser(data=data, fail_first=fail_first, size=size)
    return RequestMirror(bypasser=bypasser), bypasser


async def close(mirror):
    """Stop the sweeper task so a finished test leaves no background work behind."""
    await mirror.cleanup()


async def replay(mirror, headers=HEADERS, body=b'{"t": "1"}'):
    return await mirror.mirror_request(
        method="POST",
        path="/api/auth/client-state",
        query_string="r=abc",
        headers=headers,
        hostname="site.test",
        body=body,
    )


@pytest.mark.asyncio
async def test_pinned_session_is_reused_across_requests():
    mirror, bypasser = make_mirror()
    first = await replay(mirror)
    second = await replay(mirror)

    assert len(bypasser.opened) == 1, "the second request must reuse the open tab"
    assert first[1]["x-cf-bypasser-mode"] == "browser-pinned"
    assert first[1]["x-cf-bypasser-session"] == "login-1"
    assert bypasser.opened[0][0] == "https://site.test/"
    assert bypasser.opened[0][1] == {"a": "1", "b": "2"}
    assert len(bypasser.opened[0][2].requests) == 2
    assert second[0] == 200
    await close(mirror)


@pytest.mark.asyncio
async def test_pinned_sessions_differ_by_key():
    mirror, bypasser = make_mirror()
    await replay(mirror)
    await replay(mirror, headers={**HEADERS, "x-mirror-session": "login-2"})

    assert len(bypasser.opened) == 2
    await close(mirror)


@pytest.mark.asyncio
async def test_pinned_cap_evicts_the_oldest_session():
    mirror, bypasser = make_mirror(size=2)   # cap = pool size - 1 = 1
    await replay(mirror)
    await replay(mirror, headers={**HEADERS, "x-mirror-session": "login-2"})

    assert len(bypasser.closed) == 1
    assert bypasser.closed[0].closed is True
    await close(mirror)


@pytest.mark.asyncio
async def test_idle_pinned_session_is_swept_before_a_new_one_opens():
    mirror, bypasser = make_mirror(size=3)
    mirror.max_pinned = 3
    await replay(mirror)

    mirror.pinned_ttl = -1   # pretend it has been idle beyond the TTL
    await replay(mirror, headers={**HEADERS, "x-mirror-session": "login-2"})

    assert len(bypasser.closed) == 1
    await close(mirror)


@pytest.mark.asyncio
async def test_lost_tab_reopens_once():
    mirror, bypasser = make_mirror(fail_first=True)
    status, headers, _ = await replay(mirror)

    assert status == 200
    assert len(bypasser.opened) == 2      # the dead tab was dropped and reopened
    assert len(bypasser.closed) == 1
    await close(mirror)


@pytest.mark.asyncio
async def test_pinned_open_failure_carries_reason():
    class FailingBypasser(FakePinnedBypasser):
        async def open_browser_session(self, *, proxy, origin_url, cookies):
            return None, "challenge_timeout"

    mirror = RequestMirror(bypasser=FailingBypasser())
    with pytest.raises(BrowserMirrorError) as err:
        await replay(mirror)
    assert err.value.reason == "challenge_timeout"


@pytest.mark.asyncio
async def test_background_sweeper_releases_an_abandoned_session():
    """A client that walks away must not keep a browser leased: the sweeper closes it."""
    mirror, bypasser = make_mirror(size=2)
    mirror.pinned_ttl = 0.4
    await replay(mirror)
    assert not bypasser.closed

    await asyncio.sleep(0.8)   # sweeper interval = ttl / 4 = 0.1s

    assert len(bypasser.closed) == 1
    assert bypasser.closed[0].closed is True
    await close(mirror)


@pytest.mark.asyncio
async def test_cleanup_cancels_the_sweeper_and_closes_sessions():
    mirror, bypasser = make_mirror()
    await replay(mirror)
    await mirror.cleanup()

    assert mirror._sweeper is None
    assert len(bypasser.closed) == 1
    assert not mirror.pinned_sessions


@pytest.mark.asyncio
async def test_same_key_on_another_host_does_not_reuse_the_tab():
    """A pinned tab is per-origin: reusing it for another host would be a cross-origin fetch."""
    mirror, bypasser = make_mirror(size=3)
    mirror.max_pinned = 3
    await replay(mirror)
    await mirror.mirror_request(
        method="POST",
        path="/api/auth/client-state",
        query_string="r=abc",
        headers={**HEADERS, "x-hostname": "other.test"},
        hostname="other.test",
        body=b'{"t": "1"}',
    )

    assert len(bypasser.opened) == 2
    assert bypasser.opened[1][0] == "https://other.test/"
    await close(mirror)


@pytest.mark.asyncio
async def test_a_failing_close_does_not_break_the_next_open():
    class FailingClose(FakePinnedBypasser):
        async def close_browser_session(self, session):
            await super().close_browser_session(session)
            raise RuntimeError("dispose failed")

    bypasser = FailingClose(size=2)
    mirror = RequestMirror(bypasser=bypasser)
    await replay(mirror)   # cap = 1, so the next key evicts this one

    status, headers, _ = await replay(mirror, headers={**HEADERS, "x-mirror-session": "login-2"})

    assert status == 200
    assert headers["x-cf-bypasser-session"] == "login-2"
    await close(mirror)
