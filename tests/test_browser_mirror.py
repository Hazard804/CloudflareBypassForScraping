"""Browser-mode mirroring: replay a request from inside the browser that cleared the challenge.

These cover the wiring without launching a browser: header routing, which headers may reach
the page, how the response is rewritten, and the cookie-jar hand-off (a page cannot read
Set-Cookie, so the jar has to be returned explicitly).
"""

import base64
import json

import pytest

from cf_bypasser.core.mirror import BrowserMirrorError, RequestMirror


class FakeBypasser:
    """Stand-in for CFBypasser: records the replay call and returns a canned response."""

    def __init__(self, data=None, reason="blocked"):
        self.calls = []
        self.data = data
        self.reason = reason

    async def browser_request(self, **kwargs):
        self.calls.append(kwargs)
        if self.data is None:
            return None, self.reason
        return self.data, ""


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
    """FakeBypasser that can open/close pinned browser sessions."""

    def __init__(self, data, fail_first=False):
        self.pool = FakePool()
        self.data = data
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


def replay_data(
    status=200,
    body=b'{"ok": true}',
    type_="application/json",
    headers=None,
    cookies=None,
    url="https://site.test/api/x",
):
    return {
        "status_code": status,
        "content_type": type_,
        "url": url,
        "redirected": False,
        "headers": headers if headers is not None else {"content-type": type_},
        "body": body,
        "cookies": cookies if cookies is not None else {"__Host-sid": "s1", "cf_clearance": "c1"},
        "user_agent": "UA/1",
    }


HEADERS = {
    "x-hostname": "site.test",
    "x-mirror-mode": "browser",
    "x-mirror-return-cookies": "1",
    "x-auth-token": "secret",
    "cookie": "a=1; b=2",
    "content-type": "application/json",
    "x-csrftoken": "csrf",
    "user-agent": "python-requests/2.32.3",
    "accept-encoding": "gzip, deflate",
    "sec-fetch-mode": "cors",
    "origin": "https://site.test",
    "referer": "https://site.test/login",
    "host": "site.test",
}


def make_mirror(data=None, reason="blocked"):
    bypasser = FakeBypasser(data=data, reason=reason)
    return RequestMirror(bypasser=bypasser), bypasser


async def replay(mirror, headers=HEADERS, body=b'{"t": "1"}', query="r=abc"):
    return await mirror.mirror_request(
        method="POST",
        path="/api/auth/client-state",
        query_string=query,
        headers=headers,
        hostname="site.test",
        body=body,
    )


@pytest.mark.asyncio
async def test_browser_mode_replays_through_the_browser():
    mirror, bypasser = make_mirror(data=replay_data())
    status, headers, content = await replay(mirror)

    assert status == 200
    assert content == b'{"ok": true}'
    assert len(bypasser.calls) == 1
    assert headers["x-cf-bypasser-mode"] == "browser"
    assert headers["x-cf-bypasser-final-url"] == "https://site.test/api/x"


@pytest.mark.asyncio
async def test_request_targets_the_built_url_and_warms_up_on_the_origin():
    mirror, bypasser = make_mirror(data=replay_data())
    await replay(mirror)

    call = bypasser.calls[0]
    assert call["method"] == "POST"
    assert call["url"] == "https://site.test/api/auth/client-state?r=abc"
    assert call["origin_url"] == "https://site.test/"
    assert call["body"] == b'{"t": "1"}'


@pytest.mark.asyncio
async def test_control_and_browser_owned_headers_never_reach_the_page():
    mirror, bypasser = make_mirror(data=replay_data())
    await replay(mirror)

    sent = {k.lower() for k in bypasser.calls[0]["headers"]}
    assert "x-hostname" not in sent
    assert "x-auth-token" not in sent
    assert "x-mirror-mode" not in sent
    assert "x-mirror-return-cookies" not in sent
    # the browser owns these: replays from HTTP clients contradict its own fingerprint
    assert "cookie" not in sent
    assert "user-agent" not in sent
    assert "accept-encoding" not in sent
    assert "origin" not in sent
    assert "referer" not in sent
    assert "host" not in sent
    assert not any(name.startswith("sec-") for name in sent)
    # caller intent that a page request must keep
    assert bypasser.calls[0]["headers"]["content-type"] == "application/json"
    assert bypasser.calls[0]["headers"]["x-csrftoken"] == "csrf"


@pytest.mark.asyncio
async def test_cookie_header_seeds_the_context_jar():
    mirror, bypasser = make_mirror(data=replay_data())
    await replay(mirror)

    assert bypasser.calls[0]["cookies"] == {"a": "1", "b": "2"}


@pytest.mark.asyncio
async def test_response_body_wins_over_upstream_length_and_encoding():
    mirror, _ = make_mirror(data=replay_data(
        body=b"plain text",
        headers={"content-type": "text/plain", "content-length": "99", "content-encoding": "br",
                 "set-cookie": "__Host-sid=new"},
    ))
    status, headers, content = await replay(mirror)

    lowered = {k.lower(): v for k, v in headers.items()}
    assert lowered["content-length"] == str(len(content))
    assert lowered["content-encoding"] == "identity"
    assert "set-cookie" not in lowered


@pytest.mark.asyncio
async def test_cookie_jar_is_returned_only_when_asked_for():
    mirror, _ = make_mirror(data=replay_data())
    _, headers, _ = await replay(mirror)

    raw = headers["x-cf-bypasser-cookie-jar-b64"]
    jar = json.loads(base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8"))
    assert jar == {"__Host-sid": "s1", "cf_clearance": "c1"}

    without = {k: v for k, v in HEADERS.items() if k != "x-mirror-return-cookies"}
    _, headers_without, _ = await replay(mirror, headers=without)
    assert not any(k.lower() == "x-cf-bypasser-cookie-jar-b64" for k in headers_without)


@pytest.mark.asyncio
async def test_mode_header_is_case_insensitive_and_accepts_page_alias():
    mirror, bypasser = make_mirror(data=replay_data())
    headers = {k.upper(): v for k, v in HEADERS.items() if k != "x-mirror-mode"}
    headers["X-Mirror-Mode"] = "PAGE"

    await replay(mirror, headers=headers)
    assert len(bypasser.calls) == 1


@pytest.mark.asyncio
async def test_browser_failure_carries_its_reason():
    mirror, _ = make_mirror(data=None, reason="challenge_timeout")

    with pytest.raises(BrowserMirrorError) as err:
        await replay(mirror)
    assert err.value.reason == "challenge_timeout"
