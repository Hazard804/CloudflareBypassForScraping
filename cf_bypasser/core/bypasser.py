import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from curl_cffi import requests as curl_requests

from cf_bypasser.browser.context import BrowserContextSession
from cf_bypasser.browser.pool import BrowserPool
from cf_bypasser.browser.relay import RelayRegistry, needs_relay
from cf_bypasser.browser.session import PinnedBrowserSession
from cf_bypasser.cache.cookie_cache import CookieCache
from cf_bypasser.core import challenge, turnstile
from cf_bypasser.utils.constants import (
    CACHE_ENABLED,
    DEFAULT_CACHE_FILE,
    FETCH_MAX_BYTES,
    IP_CHECK_ENABLED,
    JOB_TIMEOUT_SECONDS,
    TURNSTILE_TIMEOUT_SECONDS,
)
from cf_bypasser.utils.ipcheck import get_exit_ip
from cf_bypasser.utils.misc import cache_key, per_loop
from cf_bypasser.utils.security import redact_proxy

# One in-flight lock registry per event loop (multi-loop pytest safe).
_inflight_locks: dict = {}


@asynccontextmanager
async def _inflight(key: str):
    """Serialize same-URL solves, dropping the lock once no request is waiting on it.

    A plain per-key lock registry grows forever on a server that sees many distinct
    hosts/proxies; reference counting keeps only the locks that are actually in use.
    """
    loop = asyncio.get_running_loop()
    registry = per_loop(_inflight_locks, dict)
    entry = registry.get(key)
    if entry is None:
        entry = [asyncio.Lock(), 0]
        registry[key] = entry
    entry[1] += 1
    try:
        async with entry[0]:
            yield
    finally:
        entry[1] -= 1
        if entry[1] <= 0:
            if registry.get(key) is entry:
                registry.pop(key, None)
            if not registry:
                _inflight_locks.pop(loop, None)


class CFBypasser:
    """Cloudflare bypasser on a pool of reused DrissionPage browsers, with cookie caching."""

    def __init__(
        self,
        log: bool = True,
        cache_file: str = DEFAULT_CACHE_FILE,
        pool: Optional[BrowserPool] = None,
        relays: Optional[RelayRegistry] = None,
        cache_enabled: Optional[bool] = None,
    ):
        self.log = log
        self.cache_enabled = CACHE_ENABLED if cache_enabled is None else cache_enabled
        self.cookie_cache = CookieCache(cache_file, enabled=self.cache_enabled)
        self.pool = pool or BrowserPool()
        self.relays = relays or RelayRegistry()

    def log_message(self, message: str) -> None:
        if self.log:
            logging.info(message)

    async def start(self) -> None:
        if not self.pool.started:
            await self.pool.start()

    def parse_proxy(self, proxy: str) -> Optional[str]:
        """Normalize a proxy URL to scheme://[user:pass@]host:port; None if invalid."""
        try:
            parsed = urlparse(proxy)
            if not parsed.scheme or not parsed.hostname or not parsed.port:
                self.log_message(f"Invalid proxy format: {redact_proxy(proxy)}")
                return None
            return proxy
        except Exception as e:
            # urlparse's message can echo part of the password ("Port could not be cast ... 'pa'")
            self.log_message(f"Error parsing proxy {redact_proxy(proxy)}: {type(e).__name__}")
            return None

    async def _resolve_proxy(self, proxy: Optional[str]) -> Tuple[Optional[str], bool]:
        """Return (proxyServer for Chrome, whether a relay was acquired)."""
        if not proxy:
            return None, False
        if not self.parse_proxy(proxy):
            # never silently fall back to direct: that leaks the real IP
            raise ValueError(f"Invalid proxy, refusing to continue direct: {redact_proxy(proxy)}")
        if needs_relay(proxy):
            return await self.relays.acquire(proxy), True
        parsed = urlparse(proxy)
        self.log_message(f"Using proxy: {parsed.scheme}://{parsed.hostname}:{parsed.port}")
        return proxy, False

    @staticmethod
    def _is_trustworthy(cookies: Dict[str, str], state: Any) -> bool:
        """Decide whether a solved page produced a usable session.

        Only an *interactive* challenge makes Cloudflare issue cf_clearance. A site that is merely
        proxied (state "none") never sets one, so requiring it there rejected every good session
        and reported it as a bypass failure. A legacy boolean (True = "CF was detected") keeps the
        old clearance requirement.
        """
        if state == challenge.STATE_BLOCK or state == challenge.STATE_ERROR:
            return False
        if state == challenge.STATE_INTERACTIVE:
            return bool(cookies.get("cf_clearance"))
        if state == challenge.STATE_NONE:
            return True
        if state is False:
            # legacy "no CF was detected" boolean
            return True
        # None (unknown/legacy callers) and True both mean "CF was in play" -> demand clearance
        return bool(cookies.get("cf_clearance"))

    @staticmethod
    def _failure_reason(state: Any) -> str:
        """Stable machine-readable reason for `None` results (surfaced as error_code)."""
        if state == challenge.STATE_BLOCK:
            return "blocked"
        if state == challenge.STATE_INTERACTIVE:
            return "challenge_timeout"
        if state == challenge.STATE_ERROR:
            return "navigation_failed"
        return "bypass_failed"

    async def _read_valid_cache(self, key: str, proxy: Optional[str]):
        """Return a still-valid cache entry, or None — invalidating it if the proxy exit IP rotated."""
        cached = self.cookie_cache.get(key)
        if not cached:
            return None
        if IP_CHECK_ENABLED and cached.exit_ip:
            current = await get_exit_ip(proxy)
            if current and current != cached.exit_ip:
                self.log_message(f"Proxy exit IP changed ({cached.exit_ip} -> {current}); invalidating cookies for {key}")
                self.cookie_cache.invalidate(key)
                return None
        return cached

    def _job(
        self,
        browser: Any,
        url: str,
        proxy_server: Optional[str],
        cached_cookies: Optional[Dict[str, str]],
        mode: str,
    ) -> Tuple[Optional[Dict[str, Any]], str]:
        """Runs in a worker thread: one disposable context, solve, extract. mode: cookies | html | fetch.

        Returns (data, state); data is None unless the page came back usable.
        """
        with BrowserContextSession(browser, proxy_server) as session:
            if cached_cookies:
                self.log_message("Restoring cached cookies...")
                session.set_cookies(cached_cookies, url)
            # a binary URL would trigger a download, so solve on the origin and fetch from the page
            target = challenge.origin_of(url) if mode == "fetch" else url
            result = challenge.solve(session.tab, target, self.log_message)
            if not result.success:
                return None, result.state or challenge.STATE_ERROR
            data: Dict[str, Any] = {}
            if mode == "html":
                data["html"] = challenge.stable_html(session.tab)
                data["url"] = session.tab.url
                data["status_code"] = result.status
            elif mode == "fetch":
                data.update(challenge.fetch_in_page(session.tab, url, FETCH_MAX_BYTES))
                if data["content_type"].lower().startswith("text/html"):
                    # maybe a site's own JS gate in front of a file (e.g. ScienceDirect PDFs, #121):
                    # follow it in the browser, then download the signed file URL it lands on
                    file_url = challenge.find_file_url(session.tab, url, self.log_message)
                    if file_url:
                        data.update(self._download(file_url, session.get_cookies(), session.user_agent(),
                                                   proxy_server, url))
            data["cookies"] = session.get_cookies()
            data["user_agent"] = session.user_agent()
            return data, result.state or challenge.STATE_NONE

    @staticmethod
    def _download(url: str, cookies: Dict[str, str], user_agent: str, proxy_server: Optional[str],
                  referer: str) -> Dict[str, Any]:
        """Fetch a file with the browser's cookies/UA through the same proxy (relay), so the IP matches."""
        proxies = {"http": proxy_server, "https": proxy_server} if proxy_server else None
        with curl_requests.Session(impersonate="chrome", proxies=proxies) as s:
            r = s.get(url, cookies=cookies, headers={"User-Agent": user_agent, "Referer": referer},
                      timeout=60, stream=True)
            body = bytearray()
            for chunk in r.iter_content():
                body.extend(chunk)
                if len(body) > FETCH_MAX_BYTES:
                    raise ValueError(f"fetch failed: too large (> {FETCH_MAX_BYTES} bytes)")
            return {
                "status_code": r.status_code,
                "content_type": r.headers.get("content-type") or "application/octet-stream",
                "url": url,
                "body": bytes(body),
            }

    def _job_turnstile(
        self,
        browser: Any,
        url: str,
        sitekey: str,
        action: Optional[str],
        cdata: Optional[str],
        pagedata: Optional[str],
        proxy_server: Optional[str],
        timeout: float,
    ) -> Optional[Dict[str, Any]]:
        """Worker thread job: lease context, inject widget-only page into runtime browser, solve turnstile."""
        with BrowserContextSession(browser, proxy_server) as session:
            result = turnstile.inject_and_solve_turnstile(
                session.tab,
                url=url,
                sitekey=sitekey,
                action=action,
                cdata=cdata,
                pagedata=pagedata,
                timeout=timeout,
                log=self.log_message,
            )
            if not result.success or not result.token:
                return None
            return {
                "token": result.token,
                "user_agent": session.user_agent(),
                "elapsed_time": result.elapsed_seconds,
                "cookies": session.get_cookies(),
            }

    async def _run_in_browser(self, url, proxy, key, *, restore_cookies: bool, mode: str):
        """Lease a browser, solve in a fresh context, cache trustworthy cookies.

        Returns (data, reason): data is a dict on success and reason is "".
        On failure data is None and reason is a stable code ("blocked", "challenge_timeout",
        "cookie_missing_clearance", "job_timeout", "browser_error", "navigation_failed").
        """
        self.cookie_cache.clear_expired()
        cached_cookies = None
        if restore_cookies:
            cached = await self._read_valid_cache(key, proxy)
            if cached:
                cached_cookies = cached.cookies
                self.log_message(f"Found cached cookies for {url}")

        relayed = False
        try:
            proxy_server, relayed = await self._resolve_proxy(proxy)
            async with self.pool.lease() as slot:
                try:
                    data, state = await asyncio.wait_for(
                        self.pool.run(self._job, slot.browser, url, proxy_server, cached_cookies, mode),
                        timeout=JOB_TIMEOUT_SECONDS,
                    )
                except BaseException:
                    # the worker thread may still be driving this browser; never hand it out again
                    slot.poisoned = True
                    raise
            if data and self._is_trustworthy(data["cookies"], state):
                exit_ip = await get_exit_ip(proxy) if IP_CHECK_ENABLED else None
                self.cookie_cache.set(key, data["cookies"], data["user_agent"], exit_ip=exit_ip)
                return data, ""
            if data:
                self.log_message("CF detected but no cf_clearance cookie -- not caching")
                return None, "cookie_missing_clearance"
            return None, self._failure_reason(state)
        except asyncio.TimeoutError:
            self.log_message(f"Browser job for {url} exceeded {JOB_TIMEOUT_SECONDS}s; restarting that browser")
            return None, "job_timeout"
        except Exception as e:
            self.log_message(f"Error running browser for {url}: {e}")
            return None, "browser_error"
        finally:
            if relayed:
                await self.relays.release(proxy)

    async def get_or_generate_cookies(
        self, url: str, proxy: Optional[str] = None, bypass_cache: bool = False
    ) -> Optional[Dict[str, Any]]:
        """Get cached cookies or generate new ones; bypass_cache ignores a still-valid entry."""
        data, _ = await self.get_cookies_detailed(url, proxy, bypass_cache=bypass_cache)
        return data

    async def get_cookies_detailed(
        self, url: str, proxy: Optional[str] = None, bypass_cache: bool = False
    ) -> Tuple[Optional[Dict[str, Any]], str]:
        """Same as get_or_generate_cookies but also returns why it failed ("" on success)."""
        key = cache_key(urlparse(url).netloc, proxy)

        if not bypass_cache:
            cached = await self._read_valid_cache(key, proxy)
            if cached:
                return {"cookies": cached.cookies, "user_agent": cached.user_agent}, ""

        requested_at = datetime.now()
        if not self.cache_enabled:
            # nothing to share between waiters, so don't serialize same-host requests
            return await self._run_in_browser(url, proxy, key, restore_cookies=False, mode="cookies")

        async with _inflight(key):
            # another waiter may have populated the cache while we queued; with bypass_cache,
            # only cookies generated after this request arrived count as fresh
            cached = await self._read_valid_cache(key, proxy)
            if cached and (not bypass_cache or cached.timestamp >= requested_at):
                return {"cookies": cached.cookies, "user_agent": cached.user_agent}, ""

            self.log_message(f"Generating fresh cookies for {key}...")
            return await self._run_in_browser(url, proxy, key, restore_cookies=False, mode="cookies")

    async def get_or_generate_html(self, url: str, proxy: Optional[str] = None, bypass_cache: bool = False) -> Optional[Dict[str, Any]]:
        """Get HTML content along with cookies (cached or fresh)."""
        data, _ = await self.get_html_detailed(url, proxy, bypass_cache=bypass_cache)
        return data

    async def get_html_detailed(self, url: str, proxy: Optional[str] = None, bypass_cache: bool = False) -> Tuple[Optional[Dict[str, Any]], str]:
        """Same as get_or_generate_html but also returns why it failed ("" on success)."""
        key = cache_key(urlparse(url).netloc, proxy)
        self.log_message(f"Getting HTML content for {url}...")
        # no in-flight lock: HTML is fetched fresh per request, bounded by the pool size
        return await self._run_in_browser(url, proxy, key, restore_cookies=not bypass_cache, mode="html")

    async def fetch_bytes(self, url: str, proxy: Optional[str] = None, bypass_cache: bool = False) -> Optional[Dict[str, Any]]:
        """Raw response bytes (PDFs, images, JSON...) fetched by the browser after clearing the challenge."""
        data, _ = await self.fetch_bytes_detailed(url, proxy, bypass_cache=bypass_cache)
        return data

    async def fetch_bytes_detailed(self, url: str, proxy: Optional[str] = None, bypass_cache: bool = False) -> Tuple[Optional[Dict[str, Any]], str]:
        """Same as fetch_bytes but also returns why it failed ("" on success)."""
        key = cache_key(urlparse(url).netloc, proxy)
        self.log_message(f"Fetching bytes for {url}...")
        return await self._run_in_browser(url, proxy, key, restore_cookies=not bypass_cache, mode="fetch")

    def _job_browser_http(
        self,
        browser: Any,
        method: str,
        url: str,
        origin_url: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        cookies: Dict[str, str],
        proxy_server: Optional[str],
        max_bytes: int,
    ) -> Tuple[Optional[Dict[str, Any]], str]:
        """Worker thread job: solve the challenge on the origin, then replay the request in-page.

        Returns (data, state); data is None unless the page came back usable.
        """
        with BrowserContextSession(browser, proxy_server) as session:
            # the caller's session cookies must be in the context *before* the first navigation,
            # otherwise the site rotates in a fresh anonymous session and the replay is logged out
            if cookies:
                session.set_cookies(cookies, origin_url)
            result = challenge.solve(session.tab, origin_url, self.log_message)
            if not result.success:
                return None, result.state or challenge.STATE_ERROR
            data = challenge.request_in_page(session.tab, method, url, headers, body, max_bytes)
            data["cookies"] = session.get_cookies()
            data["user_agent"] = session.user_agent()
            return data, result.state or challenge.STATE_NONE

    async def browser_request(
        self,
        *,
        method: str,
        url: str,
        origin_url: str,
        headers: Dict[str, str],
        body: Optional[bytes] = None,
        cookies: Optional[Dict[str, str]] = None,
        proxy: Optional[str] = None,
    ) -> Tuple[Optional[Dict[str, Any]], str]:
        """Replay one request inside a leased browser that has just cleared the challenge.

        The response comes back with the context's cookie jar, because a browser-mode response
        never exposes Set-Cookie to the caller: the caller has to be handed the jar instead.
        Cookie *cache* is deliberately untouched — the jar here belongs to one caller's session,
        not to a host-wide clearance.
        """
        relayed = False
        try:
            proxy_server, relayed = await self._resolve_proxy(proxy)
            async with self.pool.lease() as slot:
                try:
                    data, state = await asyncio.wait_for(
                        self.pool.run(
                            self._job_browser_http,
                            slot.browser,
                            method,
                            url,
                            origin_url,
                            headers,
                            body,
                            cookies or {},
                            proxy_server,
                            FETCH_MAX_BYTES,
                        ),
                        timeout=JOB_TIMEOUT_SECONDS,
                    )
                except BaseException:
                    # the worker thread may still be driving this browser; never hand it out again
                    slot.poisoned = True
                    raise
            if not data:
                return None, self._failure_reason(state)
            return data, ""
        except asyncio.TimeoutError:
            self.log_message(f"Browser request to {url} exceeded {JOB_TIMEOUT_SECONDS}s; restarting that browser")
            return None, "job_timeout"
        except Exception as e:
            self.log_message(f"Error replaying request to {url} in browser: {e}")
            return None, "browser_error"
        finally:
            if relayed:
                await self.relays.release(proxy)

    async def open_browser_session(
        self,
        *,
        proxy: Optional[str],
        origin_url: str,
        cookies: Optional[Dict[str, str]] = None,
    ) -> Tuple[Optional[PinnedBrowserSession], str]:
        """Lease a browser slot and keep it open as one solved tab (see PinnedBrowserSession).

        Returns (session, reason): on failure session is None and the slot/proxy are released.
        The caller owns the session and must call `close_browser_session` on it.
        """
        proxy_server, relayed = await self._resolve_proxy(proxy)
        try:
            slot = await self.pool.acquire()
        except BaseException:
            if relayed:
                await self.relays.release(proxy)
            raise
        try:
            session, state = await asyncio.wait_for(
                self.pool.run(PinnedBrowserSession.open, slot.browser, proxy_server, origin_url,
                              cookies or {}, self.log_message),
                timeout=JOB_TIMEOUT_SECONDS,
            )
        except BaseException:
            # the worker thread may still be driving this browser; never hand it out again
            slot.poisoned = True
            self.pool.release(slot)
            if relayed:
                await self.relays.release(proxy)
            raise
        if session is None:
            self.pool.release(slot)
            if relayed:
                await self.relays.release(proxy)
            return None, self._failure_reason(state)
        session.slot = slot
        session.proxy = proxy
        session.relayed = relayed
        return session, ""

    async def close_browser_session(self, session: PinnedBrowserSession) -> None:
        """Dispose the pinned context, then hand its slot back (any cleanup failure recycles it)."""
        if session is None or getattr(session, "slot", None) is None:
            return
        try:
            await self.pool.run(session.close)
        except Exception as e:
            self.log_message(f"Closing pinned browser session failed: {e}")
            session.slot.poisoned = True
        finally:
            self.pool.release(session.slot)
            if session.relayed:
                await self.relays.release(session.proxy)

    async def get_turnstile_token(
        self,
        url: str,
        sitekey: str,
        action: Optional[str] = None,
        cdata: Optional[str] = None,
        pagedata: Optional[str] = None,
        proxy: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        """Generate a Cloudflare Turnstile token by injecting a widget-only page into a runtime browser."""
        solve_timeout = timeout or TURNSTILE_TIMEOUT_SECONDS
        total_job_timeout = max(JOB_TIMEOUT_SECONDS, solve_timeout + 15)
        self.log_message(f"Starting Turnstile token generation for {url} (sitekey: {sitekey})...")
        relayed = False
        try:
            proxy_server, relayed = await self._resolve_proxy(proxy)
            async with self.pool.lease() as slot:
                try:
                    data = await asyncio.wait_for(
                        self.pool.run(
                            self._job_turnstile,
                            slot.browser,
                            url,
                            sitekey,
                            action,
                            cdata,
                            pagedata,
                            proxy_server,
                            solve_timeout,
                        ),
                        timeout=total_job_timeout,
                    )
                except BaseException:
                    slot.poisoned = True
                    raise
            return data
        except asyncio.TimeoutError:
            self.log_message(f"Turnstile job for {url} exceeded {total_job_timeout}s; restarting that browser")
            return None
        except Exception as e:
            self.log_message(f"Error solving Turnstile for {url}: {e}")
            return None
        finally:
            if relayed:
                await self.relays.release(proxy)

    async def cleanup(self) -> None:
        """Quit all pooled browsers and close proxy relays."""
        await self.pool.stop()
        await self.relays.close_all()
