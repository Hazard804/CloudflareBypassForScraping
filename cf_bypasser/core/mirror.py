import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import time
import traceback
from collections import OrderedDict
from typing import Dict, Any, Optional, Tuple
from urllib.parse import urlparse

from curl_cffi.requests import AsyncSession

from cf_bypasser.core.bypasser import CFBypasser
from cf_bypasser.core.challenge import origin_of
from cf_bypasser.utils.config import BrowserConfig
from cf_bypasser.utils.misc import cache_key
from cf_bypasser.utils.constants import (
    CF_COOKIE_PREFIXES,
    CHROME_HEADERS,
    FETCH_MAX_BYTES,
    IMPERSONATE,
    MAX_SESSIONS,
    MIRROR_MAX_RETRIES,
    MIRROR_RETRY_BACKOFF_SECONDS,
    SESSION_TIMEOUT_SECONDS,
)

# Transport-level headers belong to the client library, not to the caller: forwarding
# "Connection: keep-alive" or a python-requests "Accept-Encoding: gzip, deflate"
# alongside a Chrome user-agent is a fingerprint mismatch Cloudflare flags.
HOP_BY_HOP_HEADERS = frozenset({
    "connection", "proxy-connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade",
})

# Headers a real Chrome derives from its own navigation; always rebuilt for the target UA.
CLIENT_HINT_HEADERS = frozenset({
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-fetch-dest", "sec-fetch-mode",
    "sec-fetch-site", "sec-fetch-user",
})

_CHROME_VERSION_RE = re.compile(r"Chrome/(\d+)")

# The bypasser's own control headers: consumed here, never forwarded to the target.
MIRROR_CONTROL_HEADERS = frozenset({
    "x-hostname", "x-proxy", "x-bypass-cache", "x-auth-token", "x-impersonate",
    "x-mirror-mode", "x-mirror-return-cookies", "x-mirror-session",
})

# Header values that only a browser can produce: replayed from an HTTP client they either
# contradict the browser that actually sends the request (fetch silently drops forbidden ones
# like Cookie/User-Agent/Sec-*/Origin/Referer) or lie about how the navigation happened.
BROWSER_OWNED_HEADERS = HOP_BY_HOP_HEADERS | CLIENT_HINT_HEADERS | frozenset({
    "cookie", "host", "content-length", "accept-encoding", "accept-language",
    "user-agent", "origin", "referer",
})

# Upstream headers that must not be echoed back: the browser already decoded the body, and
# Set-Cookie is not exposed to a page (the jar is returned separately instead).
DROP_UPSTREAM_HEADERS = HOP_BY_HOP_HEADERS | frozenset({
    "content-length", "content-encoding", "set-cookie", "set-cookie2",
})

# Modes that route the request through a leased browser instead of a curl_cffi replay.
BROWSER_MIRROR_MODES = frozenset({"browser", "page"})

TRUE_VALUES = ("1", "true", "yes", "on")

# How long a pinned session may stay idle before its browser slot is handed back. Kept short
# on purpose: a pinned session removes one browser from the shared pool for its whole lifetime.
PINNED_SESSION_TTL_SECONDS = float(os.environ.get("CF_MIRROR_PINNED_TTL", "120"))
PINNED_MAX_KEY_LENGTH = 128


class BrowserMirrorError(RuntimeError):
    """Browser-mode replay failed; `reason` is a stable code (blocked, job_timeout, ...)."""

    def __init__(self, reason: str):
        self.reason = str(reason or "bypass_failed")
        super().__init__(f"browser mirror failed: {self.reason}")


def _platform_hint(user_agent: str) -> Tuple[str, str]:
    """sec-ch-ua-platform / sec-ch-ua-mobile derived from the user agent."""
    ua = user_agent.lower()
    if "android" in ua:
        return '"Android"', "?1"
    if "iphone" in ua or "ipad" in ua:
        return '"iOS"', "?1"
    if "macintosh" in ua or "mac os x" in ua:
        return '"macOS"', "?0"
    if "linux" in ua:
        return '"Linux"', "?0"
    return '"Windows"', "?0"


def client_hint_headers(user_agent: str, document: bool) -> Dict[str, str]:
    """Chromium client hints + fetch metadata matching the UA the bypass minted."""
    match = _CHROME_VERSION_RE.search(user_agent or "")
    major = match.group(1) if match else "124"
    platform, mobile = _platform_hint(user_agent or "")

    headers = {
        "sec-ch-ua": f'"Chromium";v="{major}", "Not:A-Brand";v="24", "Google Chrome";v="{major}"',
        "sec-ch-ua-mobile": mobile,
        "sec-ch-ua-platform": platform,
    }
    if document:
        headers.update({
            "sec-fetch-dest": "document",
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "sec-fetch-user": "?1",
            "upgrade-insecure-requests": "1",
        })
    else:
        headers.update({
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-origin",
        })
    return headers


class RequestMirror:
    """Handles dynamic request mirroring with Cloudflare bypass."""

    def __init__(self, bypasser: Optional[CFBypasser] = None):
        self.bypasser: CFBypasser = bypasser or CFBypasser()
        self.session_cache: "OrderedDict[str, AsyncSession]" = OrderedDict()  # LRU per host:proxy
        self.max_sessions: int = int(os.environ.get("CF_MAX_SESSIONS", str(MAX_SESSIONS)))
        # pinned browser sessions: key -> (session, last_used). Each one holds a pool slot.
        self.pinned_sessions: "OrderedDict[str, tuple]" = OrderedDict()
        self.pinned_ttl: float = PINNED_SESSION_TTL_SECONDS
        pool_size = int(getattr(getattr(self.bypasser, "pool", None), "size", 1) or 1)
        self.max_pinned: int = int(os.environ.get("CF_MIRROR_MAX_PINNED", "0")) or max(1, pool_size - 1)
        self._pinned_lock: Optional[asyncio.Lock] = None
        self._sweeper: Optional[asyncio.Task] = None
        self._closing = False

    def strip_mirror_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
        """Remove the bypasser's own control headers (incl. x-auth-token) before forwarding."""
        cleaned_headers = {}
        for key, value in headers.items():
            key_lower = key.lower()
            if key_lower not in MIRROR_CONTROL_HEADERS:
                cleaned_headers[key] = value
        return cleaned_headers

    @staticmethod
    def control_value(headers: Optional[Dict[str, str]], name: str) -> str:
        """Case-insensitive read of one control header; "" when absent."""
        target = name.lower()
        for key, value in (headers or {}).items():
            if key.lower() == target:
                return str(value or "")
        return ""

    @staticmethod
    def parse_cookie_header(value: str) -> Dict[str, str]:
        """Cookie header -> dict; later duplicates win, same as the browser's jar."""
        cookies: Dict[str, str] = {}
        for chunk in (value or "").split(";"):
            chunk = chunk.strip()
            if "=" in chunk:
                name, _, cookie_value = chunk.partition("=")
                name = name.strip()
                if name:
                    cookies[name] = cookie_value.strip()
        return cookies

    def merge_cookies(self, incoming_cookies: str, cf_cookies: Dict[str, str]) -> str:
        """Merge incoming cookies with Cloudflare clearance cookies."""
        try:
            incoming_dict = {}
            if incoming_cookies:
                for cookie in incoming_cookies.split(';'):
                    cookie = cookie.strip()
                    if '=' in cookie:
                        name, value = cookie.split('=', 1)
                        incoming_dict[name.strip()] = value.strip()

            # Only Cloudflare's own cookies are authoritative. The bypass browser also
            # carries the site's anonymous session (e.g. __Host-..._session); letting those
            # overwrite the caller's cookies would silently drop the caller's login.
            merged_cookies = dict(incoming_dict)
            for name, value in cf_cookies.items():
                if str(name).lower().startswith(CF_COOKIE_PREFIXES):
                    merged_cookies[name] = value

            cookie_pairs = [f"{name}={value}" for name, value in merged_cookies.items()]
            return '; '.join(cookie_pairs)
        except Exception as e:
            logging.error(f"Error merging cookies: {e}")
            # Fallback to CF cookies only
            return '; '.join([f"{name}={value}" for name, value in cf_cookies.items()])

    def build_target_url(self, hostname: str, path: str, query_string: Optional[str] = None) -> str:
        if not hostname.startswith(('http://', 'https://')):
            hostname = f"https://{hostname}"

        parsed = urlparse(hostname)
        base = f"{parsed.scheme}://{parsed.netloc}"

        # Collapse network-path / leading slashes so the client path can't swap the host.
        safe_path = "/" + (path or "").lstrip("/")

        url = base + safe_path
        if query_string:
            url += f"?{query_string}"

        return url

    def _new_session(self, proxy: Optional[str], impersonate: str = IMPERSONATE) -> AsyncSession:
        return AsyncSession(
            impersonate=impersonate,  # must be a target the target zone accepts
            proxies={"http": proxy, "https": proxy} if proxy else None,
            timeout=SESSION_TIMEOUT_SECONDS,
        )

    async def get_session(self, hostname: str, proxy: Optional[str] = None,
                          impersonate: str = IMPERSONATE) -> AsyncSession:
        session_key = f"{hostname}:{proxy or 'no-proxy'}:{impersonate}"

        if session_key in self.session_cache:
            self.session_cache.move_to_end(session_key)
            return self.session_cache[session_key]

        session = self._new_session(proxy, impersonate)
        self.session_cache[session_key] = session
        self.session_cache.move_to_end(session_key)

        while len(self.session_cache) > self.max_sessions:
            _, evicted = self.session_cache.popitem(last=False)
            try:
                await evicted.close()
            except Exception as e:
                logging.error(f"Error closing evicted session: {e}")

        return session

    def _prepare_request_headers(self, headers: Dict[str, str], cf_data: Dict[str, Any]) -> Dict[str, str]:
        """Rebuild the request so it looks like the browser that minted the clearance.

        Everything the caller sent is mirrored, except the headers that give away a
        non-browser HTTP client: hop-by-hop transport headers, a library-default
        `Accept: */*` / `Accept-Encoding: gzip, deflate`, and the Chromium client hints,
        which are regenerated from the bypassed user agent.
        """
        clean_headers = self.strip_mirror_headers(headers)

        # Override User-Agent with the one used for CF bypass
        user_agent = cf_data['user_agent']
        clean_headers['user-agent'] = user_agent
        clean_headers.pop("host", None)

        # rebuilt below (or owned by curl_cffi) -- never forward the caller's copy
        rebuilt = HOP_BY_HOP_HEADERS | CLIENT_HINT_HEADERS | {"accept-encoding", "host"}
        for key in [k for k in clean_headers if k.lower() in rebuilt]:
            del clean_headers[key]

        incoming_cookies = ''
        cookie_header_key = None
        for key in clean_headers:
            if key.lower() == 'cookie':
                incoming_cookies = clean_headers[key]
                cookie_header_key = key
                break

        merged_cookies = self.merge_cookies(incoming_cookies, cf_data['cookies'])

        if cookie_header_key:
            del clean_headers[cookie_header_key]
        clean_headers['Cookie'] = merged_cookies

        # a library default ("*/*") is a bot tell; a real Accept is the caller's intent, so keep it
        accept_key = next((k for k in clean_headers if k.lower() == 'accept'), None)
        accept = (clean_headers.get(accept_key) or '').strip()
        if not accept or accept == '*/*':
            if accept_key:
                del clean_headers[accept_key]
            accept = CHROME_HEADERS['Accept']
            clean_headers['Accept'] = accept

        document = 'text/html' in accept.lower()
        clean_headers['Accept-Encoding'] = CHROME_HEADERS['Accept-Encoding']

        # client hints must agree with the UA, otherwise Cloudflare sees Chrome 156 claiming
        # headers from a curl/requests client
        for key, value in client_hint_headers(user_agent, document).items():
            clean_headers[key] = value

        # remaining Chrome defaults for better impersonation (never hop-by-hop ones)
        present = {k.lower() for k in clean_headers}
        for key, value in BrowserConfig.get_chrome_headers().items():
            if key.lower() in HOP_BY_HOP_HEADERS:
                continue
            if key.lower() not in present:
                clean_headers[key] = value

        return clean_headers

    def _rewrite_response_headers(self, response: Any) -> Dict[str, str]:
        """Neutralize Content-Encoding and fix Content-Length to match the decoded body."""
        final_headers = {}
        for k, v in dict(response.headers).items():
            k_lower = k.lower()
            if k_lower == "content-encoding":
                final_headers[k] = "identity"
            elif k_lower == "content-length":
                final_headers[k] = str(len(response.content))
            else:
                final_headers[k] = v
        return final_headers

    def _browser_request_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
        """Caller headers minus everything the browser owns or that only makes sense on the wire."""
        clean: Dict[str, str] = {}
        for key, value in self.strip_mirror_headers(headers).items():
            lower = key.lower()
            if lower in BROWSER_OWNED_HEADERS or lower.startswith("sec-"):
                continue
            clean[key] = value
        return clean

    def _browser_response_headers(
        self, data: Dict[str, Any], body: bytes, return_cookies: bool, mode: str = "browser"
    ) -> Dict[str, str]:
        """Upstream (page-visible) headers -> headers safe to hand back to an HTTP client."""
        final: Dict[str, str] = {}
        for key, value in (data.get("headers") or {}).items():
            if key.lower() in DROP_UPSTREAM_HEADERS:
                continue
            final[key] = value
        # the browser hands back a decoded body, so both of these must describe what we return
        final["Content-Length"] = str(len(body))
        final["Content-Encoding"] = "identity"
        final["x-cf-bypasser-mode"] = mode
        if data.get("url"):
            final["x-cf-bypasser-final-url"] = str(data["url"])
        if data.get("user_agent"):
            final["x-cf-bypasser-user-agent"] = str(data["user_agent"])
        if return_cookies:
            # Set-Cookie is invisible to a page, so the caller gets the jar instead (base64 JSON
            # keeps the header ASCII and safe for values a cookie spec would still allow).
            jar = json.dumps(data.get("cookies") or {}, ensure_ascii=False).encode("utf-8")
            final["x-cf-bypasser-cookie-jar-b64"] = base64.urlsafe_b64encode(jar).decode("ascii")
        return final

    @staticmethod
    def pinned_key(hostname: str, raw: str) -> str:
        """Registry key for a pinned session ("" when the caller named none).

        The host is part of the key because a pinned tab is per-origin: reusing it for a second
        host would make every fetch cross-origin (CORS-blocked) instead of the same-origin
        request the caller asked for. Over-long keys are hashed rather than truncated, so two
        different keys can never collapse into one session.
        """
        raw = (raw or "").strip()
        if not raw:
            return ""
        if len(raw) > PINNED_MAX_KEY_LENGTH:
            raw = hashlib.sha1(raw.encode("utf-8")).hexdigest()
        return f"{hostname.lower()}|{raw}"

    def _pinned_lock_handle(self) -> asyncio.Lock:
        if self._pinned_lock is None:
            self._pinned_lock = asyncio.Lock()
        return self._pinned_lock

    async def _drop_pinned(self, key: str) -> None:
        """Retire one pinned session. Closing must never take the caller down with it."""
        entry = self.pinned_sessions.pop(key, None)
        if entry is None:
            return
        try:
            await self.bypasser.close_browser_session(entry[0])
        except Exception as e:
            # the slot is already back with the pool (close_browser_session releases in `finally`)
            logging.warning(f"Closing pinned browser session '{key}' failed: {e}")

    async def _sweep_pinned(self) -> None:
        """Close pinned sessions that have been idle past the TTL, so their slots come back."""
        now = time.time()
        expired = [key for key, (_, used) in self.pinned_sessions.items() if now - used > self.pinned_ttl]
        for key in expired:
            logging.info(f"Closing pinned browser session '{key}' (idle > {self.pinned_ttl:.0f}s)")
            await self._drop_pinned(key)

    async def _pinned_sweeper(self) -> None:
        """Periodic sweep: an abandoned session must never keep a browser forever.

        Sweeping only when the next session opens is not enough — a client that walks away
        leaves its slot leased with no further pinned traffic to trigger the check.
        """
        interval = max(0.2, min(self.pinned_ttl / 4, 10.0))
        while not self._closing:
            await asyncio.sleep(interval)
            try:
                await self._sweep_pinned()
            except Exception as e:
                logging.warning(f"Sweeping pinned browser sessions failed: {e}")

    def _ensure_sweeper(self) -> None:
        if self._closing:
            return
        if self._sweeper is None or self._sweeper.done():
            self._sweeper = asyncio.get_running_loop().create_task(self._pinned_sweeper())

    async def _open_pinned(
        self,
        key: str,
        *,
        proxy: Optional[str],
        origin_url: str,
        cookies: Dict[str, str],
    ) -> Any:
        """Return the live pinned session for `key`, opening one (and evicting the oldest) if needed."""
        async with self._pinned_lock_handle():
            entry = self.pinned_sessions.get(key)
            if entry is not None:
                self.pinned_sessions.move_to_end(key)
                return entry[0]

            await self._sweep_pinned()
            while len(self.pinned_sessions) >= self.max_pinned:
                oldest = next(iter(self.pinned_sessions))
                logging.info(f"Pinned session cap reached ({self.max_pinned}); closing '{oldest}'")
                await self._drop_pinned(oldest)

            session, reason = await self.bypasser.open_browser_session(
                proxy=proxy, origin_url=origin_url, cookies=cookies,
            )
            if session is None:
                raise BrowserMirrorError(reason)
            self.pinned_sessions[key] = (session, time.time())
            self._ensure_sweeper()
            return session

    async def _pinned_request(
        self,
        key: str,
        *,
        proxy: Optional[str],
        origin_url: str,
        cookies: Dict[str, str],
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes],
    ) -> Dict[str, Any]:
        session = await self._open_pinned(key, proxy=proxy, origin_url=origin_url, cookies=cookies)
        try:
            data = await self.bypasser.pool.run(
                session.request, method, url, headers, body,
                FETCH_MAX_BYTES,
            )
        except RuntimeError as e:
            # the tab went away (crash, closed, navigated to an error page): only a new tab helps
            logging.warning(f"Pinned session '{key}' lost its tab ({e}); reopening once")
            await self._drop_pinned(key)
            session = await self._open_pinned(key, proxy=proxy, origin_url=origin_url, cookies=cookies)
            data = await self.bypasser.pool.run(
                session.request, method, url, headers, body,
                FETCH_MAX_BYTES,
            )
        # sliding TTL: an active session keeps its slot, an idle one is swept. Only refresh the
        # entry if the sweeper did not retire this exact session while the request was in flight.
        entry = self.pinned_sessions.get(key)
        if entry is not None and entry[0] is session:
            self.pinned_sessions[key] = (session, time.time())
        return data

    async def mirror_request_in_browser(
        self,
        method: str,
        path: str,
        query_string: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        hostname: Optional[str] = None,
        proxy: Optional[str] = None,
        body: Optional[bytes] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        """Replay the request from inside a real browser that has just cleared the challenge.

        Used for endpoints a replayed HTTP request cannot reach: sites that gate on fetch
        metadata (`Sec-Fetch-*`), on a TLS+JS fingerprint, or that require their own JS to
        register client state first. Redirects are followed by the browser, so the caller
        sees the document the browser landed on (reported in `x-cf-bypasser-final-url`).
        """
        if not hostname:
            raise ValueError("x-hostname header is required")

        target_url = self.build_target_url(hostname, path, query_string)
        parsed = urlparse(target_url)
        origin_url = f"{parsed.scheme}://{parsed.netloc}/"

        cookies = self.parse_cookie_header(self.control_value(headers, "cookie"))
        return_cookies = self.control_value(headers, "x-mirror-return-cookies").strip().lower() in TRUE_VALUES
        request_headers = self._browser_request_headers(headers or {})
        raw_session = self.control_value(headers, "x-mirror-session").strip()
        pinned_key = self.pinned_key(hostname, raw_session)

        if pinned_key:
            logging.info(f"Mirroring {method} request to {target_url} in pinned browser session "
                         f"'{raw_session}' ({len(cookies)} caller cookies)")
            data = await self._pinned_request(
                pinned_key,
                proxy=proxy,
                origin_url=origin_url,
                cookies=cookies,
                method=method,
                url=target_url,
                headers=request_headers,
                body=body,
            )
            mode = "browser-pinned"
        else:
            logging.info(f"Mirroring {method} request to {target_url} in browser mode "
                         f"(warmup {origin_url}, {len(cookies)} caller cookies)")
            data, reason = await self.bypasser.browser_request(
                method=method,
                url=target_url,
                origin_url=origin_url,
                headers=request_headers,
                body=body,
                cookies=cookies,
                proxy=proxy,
            )
            if not data:
                raise BrowserMirrorError(reason)
            mode = "browser"

        content = data.get("body") or b""
        status_code = int(data["status_code"])
        final_headers = self._browser_response_headers(data, content, return_cookies, mode=mode)
        if pinned_key:
            final_headers["x-cf-bypasser-session"] = raw_session

        logging.info(f"Browser-mode request to {hostname}{path} completed with status {status_code} "
                     f"({len(content)} bytes, final {data.get('url')})")
        return status_code, final_headers, content

    async def mirror_request(
        self,
        method: str,
        path: str,
        query_string: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        hostname: Optional[str] = None,
        proxy: Optional[str] = None,
        bypass_cache: bool = False,
        body: Optional[bytes] = None,
        max_retries: int = MIRROR_MAX_RETRIES,
        impersonate: Optional[str] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        """Mirror the request to the target hostname (parsed by the caller) with CF bypass."""

        if not hostname:
            raise ValueError("x-hostname header is required")

        mode = self.control_value(headers, "x-mirror-mode").strip().lower()
        if mode in BROWSER_MIRROR_MODES:
            return await self.mirror_request_in_browser(
                method=method,
                path=path,
                query_string=query_string,
                headers=headers,
                hostname=hostname,
                proxy=proxy,
                body=body,
            )

        fingerprint = impersonate or IMPERSONATE

        for attempt in range(max_retries + 1):
            try:
                logging.info(f"Mirroring {method} request to {hostname}{path} "
                             f"(attempt {attempt + 1}/{max_retries + 1}, fingerprint {fingerprint})")

                target_url = self.build_target_url(hostname, path, query_string)

                # If bypass_cache is True, invalidate existing cache first
                if bypass_cache:
                    parsed_hostname = urlparse(target_url).netloc
                    self.bypasser.cookie_cache.invalidate(cache_key(parsed_hostname, proxy))

                # clearance is host-wide, so solve on the origin rather than the exact path: a
                # binary/download path (text/csv, attachments) is downloaded by the browser instead
                # of navigated to, which fails cookie generation otherwise (#133). the curl replay
                # below still hits the real path and returns its bytes.
                cf_data = await self.bypasser.get_or_generate_cookies(origin_of(target_url), proxy)

                if not cf_data:
                    raise Exception("Failed to get Cloudflare clearance cookies")

                clean_headers = self._prepare_request_headers(headers, cf_data)

                reuse = getattr(self.bypasser, "cache_enabled", True)
                # without caching, a fresh session per request: no target cookies carried between clients
                session = (await self.get_session(hostname, proxy, fingerprint) if reuse
                           else self._new_session(proxy, fingerprint))

                try:
                    response = await session.request(
                        method=method,
                        url=target_url,
                        headers=clean_headers,
                        data=body,
                        allow_redirects=False  # Let the client handle redirects
                    )
                finally:
                    if not reuse:
                        await session.close()

                status_code = response.status_code

                if status_code == 403 and attempt < max_retries:
                    logging.warning(f"Got 403 Forbidden from {hostname}, invalidating cache and retrying...")

                    parsed_hostname = urlparse(target_url).netloc
                    self.bypasser.cookie_cache.invalidate(cache_key(parsed_hostname, proxy))

                    await asyncio.sleep(MIRROR_RETRY_BACKOFF_SECONDS)
                    continue

                final_headers = self._rewrite_response_headers(response)

                logging.info(f"Request to {hostname} completed with status {status_code}")
                return status_code, final_headers, response.content

            except (KeyError, TypeError, ValueError):
                # Deterministic programming errors — retrying won't help.
                raise
            except Exception as e:
                if attempt < max_retries:
                    logging.warning(f"Request attempt {attempt + 1} failed: {e}, retrying...")
                    await asyncio.sleep(MIRROR_RETRY_BACKOFF_SECONDS)
                    continue
                else:
                    logging.error(f"Error mirroring request after {max_retries + 1} attempts: {e}")
                    logging.error(traceback.format_exc())
                    raise

    async def clear_sessions(self):
        """Close pinned browser sessions and cached HTTP sessions, keeping the mirror usable.

        Called by `/cache/clear`; unlike `cleanup()` it must not mark the mirror as closing,
        otherwise the pinned-session sweeper is never restarted and future pinned sessions
        would keep their browser slots past the TTL.
        """
        for key in list(self.pinned_sessions):
            try:
                await self._drop_pinned(key)
            except Exception as e:
                logging.error(f"Error closing pinned session {key}: {e}")
        for session in list(self.session_cache.values()):
            try:
                await session.close()
            except Exception as e:
                logging.error(f"Error closing session: {e}")
        self.session_cache.clear()

    async def cleanup(self):
        """Close mirror HTTP sessions and pinned browser sessions (the pool is its owner's job)."""
        self._closing = True
        if self._sweeper is not None:
            self._sweeper.cancel()
            try:
                await self._sweeper
            except asyncio.CancelledError:
                pass
            self._sweeper = None
        await self.clear_sessions()
