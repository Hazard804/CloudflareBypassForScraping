"""A pinned browser session: one browser slot, one context and one tab kept across requests.

Why this exists: some sites bind a short-lived token to the *client* that asked for it — the
1080 client-state challenge, for instance, is tied to the browser whose fingerprint Cloudflare
profiled when the challenge was issued. Replaying the follow-up request from another browser
instance (even one launched with identical arguments) fails that binding, while replaying it
from the same tab always passes.

A pinned session is exactly that tab. It owns the pooled browser slot for its lifetime, so the
pool is smaller by one while it is open; the mirror side keeps the TTL short and caps how many
may exist at once.
"""

from __future__ import annotations

import logging
import threading
from contextlib import ExitStack
from typing import Any, Callable, Dict, Optional, Tuple

from cf_bypasser.core import challenge

from .context import BrowserContextSession


class PinnedBrowserSession:
    """One solved tab, reused by every request that names the same session key."""

    def __init__(self, browser: Any, context: BrowserContextSession, stack: ExitStack,
                 origin_url: str, user_agent: str):
        self.browser = browser
        self.context = context
        self._stack = stack
        self.origin_url = origin_url
        self.user_agent = user_agent
        self.slot: Any = None          # set by the owner (the pooled slot)
        self.proxy: Optional[str] = None
        self.relayed = False           # whether the proxy is a locally acquired relay
        self.requests = 0
        self.closed = False
        self._lock = threading.RLock()

    # ---- lifecycle (runs on a pool thread) ----

    @classmethod
    def open(
        cls,
        browser: Any,
        proxy_server: Optional[str],
        origin_url: str,
        cookies: Optional[Dict[str, str]],
        log: Callable[[str], None],
    ) -> Tuple[Optional["PinnedBrowserSession"], str]:
        """Create a context, seed the caller's cookies, clear the challenge. (session, state)."""
        stack = ExitStack()
        try:
            context = stack.enter_context(BrowserContextSession(browser, proxy_server))
            if cookies:
                # seeded before the first navigation: otherwise the site hands out a fresh
                # anonymous session and every follow-up request is logged out
                context.set_cookies(cookies, origin_url)
            result = challenge.solve(context.tab, origin_url, log)
            if not result.success:
                stack.close()
                return None, result.state or challenge.STATE_ERROR
            session = cls(browser, context, stack, origin_url, context.user_agent())
            log(f"Pinned browser session opened on {origin_url} (state={result.state})")
            return session, result.state or challenge.STATE_NONE
        except BaseException:
            stack.close()
            raise

    def close(self) -> None:
        """Dispose the context (wipes its cookies) and let the owner recycle the slot."""
        with self._lock:
            if self.closed:
                return
            self.closed = True
            try:
                self._stack.close()
            except Exception as e:
                logging.warning(f"Closing pinned browser session failed: {e}")
            logging.info(f"Pinned browser session closed after {self.requests} request(s)")

    # ---- request path (runs on a pool thread) ----

    def _ensure_tab(self) -> None:
        if self.closed:
            raise RuntimeError("pinned browser session is closed")
        try:
            url = self.context.tab.url or ""
        except Exception:
            raise RuntimeError("pinned tab is gone")
        if url.startswith("chrome-error://"):
            raise RuntimeError("pinned tab is gone")

    def request(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        max_bytes: int,
    ) -> Dict[str, Any]:
        """Replay one request in the pinned tab; the response carries the live cookie jar."""
        with self._lock:
            self._ensure_tab()
            data = challenge.request_in_page(self.context.tab, method, url, headers, body, max_bytes)
            data["cookies"] = self.context.get_cookies()
            data["user_agent"] = self.user_agent
            self.requests += 1
            return data
