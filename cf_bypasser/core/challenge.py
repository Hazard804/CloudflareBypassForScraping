import base64
import json
import logging
from dataclasses import dataclass
from time import monotonic, sleep
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlsplit

from DrissionPage._elements.chromium_element import ChromiumElement
from DrissionPage._pages.chromium_frame import ChromiumFrame

from cf_bypasser.utils.constants import (
    CHALLENGE_POLL_SECONDS,
    CHALLENGE_TIMEOUT_SECONDS,
    CLICK_COOLDOWN_SECONDS,
    DEFAULT_TIMEOUT_MS,
    HTML_SETTLE_MAX_SECONDS,
    HTML_SETTLE_POLL_SECONDS,
    HTML_SETTLE_STABLE_ROUNDS,
)

# The four page states a navigation can land on. "none" is the important one: the site answered
# with its own content and there is no challenge to solve, so there is nothing to fail on.
STATE_NONE = "none"
STATE_INTERACTIVE = "interactive"
STATE_BLOCK = "block"
STATE_ERROR = "error"


@dataclass(frozen=True)
class ChallengeResult:
    """Outcome of one navigate-and-solve cycle.

    `state` says what the page actually was (see STATE_*); it is what downstream trust decisions
    must use. The first three fields still iterate as a 3-tuple so existing
    `success, cf_detected, status = solve(...)` callers keep working.
    """

    success: bool
    cf_detected: bool
    status: int
    state: Optional[str] = None

    def __iter__(self):
        return iter((self.success, self.cf_detected, self.status))


# block-specific phrases; "cloudflare ray id" alone is NOT enough (legit footers have it)
BLOCK_MARKERS = (
    "you have been blocked",
    "sorry, you have been blocked",
    "error 1020",
    "access denied",
)

# Markers that only a real Cloudflare interstitial carries. Deliberately narrow: the challenge
# script Cloudflare injects into *every* proxied page (static.cloudflareinsights.com beacons and
# /cdn-cgi/challenge-platform/scripts/jsd/...) is NOT a challenge, and treating it as one made
# ordinary pages look protected -- which then forced a cf_clearance requirement that sites without
# an active challenge never satisfy.
INTERACTIVE_MARKERS = (
    "cf-chl-widget",
    "cf_chl_opt",
    "__cf_chl",
    "challenge-platform/h/",
    "challenge-form",
    "challenge-running",
    "verify you are human",
    "please complete the captcha",
    "checking your browser",
)

# Cloudflare writes these titles itself, so they are the most reliable single signal (and they
# still match challenge variants whose scripts we do not recognise yet). Kept free of generic
# phrases like "please wait" -- a false positive here would make a healthy page fail.
INTERACTIVE_TITLES = (
    "just a moment",
    "attention required",
    "请稍候",
    "稍等片刻",
    "正在验证",
)

# inline on every running interstitial, gone once cleared -- unlike /cdn-cgi/challenge-platform/,
# which a cleared page still loads for scoring. the "just a moment" title lags the HTML through a
# slow proxy, so without this is_bypassed reports success on the first poll, before the checkbox
# is ever clicked, and no cf_clearance is ever minted (#131).
CHALLENGE_ACTIVE_MARKER = "_cf_chl_opt"

_NAV_STATUS_JS = "return (performance.getEntriesByType('navigation')[0] || {}).responseStatus || 0"


def _attrs(node: dict) -> dict:
    flat = node.get("attributes", [])
    return dict(zip(flat[::2], flat[1::2]))


def _open_frame(owner: Any, backend_id: int) -> Any:
    """ChromiumFrame without DrissionPage's singleton trap.

    A failed cross-origin __init__ leaves a half-built object in ChromiumFrame._Frames, and the
    next lookup of that frame id spins forever waiting for it; clear such entries before and after.
    """
    node = owner._run_cdp("DOM.describeNode", backendNodeId=backend_id)["node"]
    frame_id = node.get("frameId")
    stale = ChromiumFrame._Frames.get(frame_id)
    if stale is not None and getattr(stale, "_type", None) != "ChromiumFrame":
        ChromiumFrame._Frames.pop(frame_id, None)
    try:
        return ChromiumFrame(owner, ChromiumElement(owner, backend_id=backend_id), info={"node": node})
    except BaseException:
        ChromiumFrame._Frames.pop(frame_id, None)
        raise


def forget_frames(tab: Any) -> None:
    """Drop DrissionPage's cached frame objects for a tab that is going away (they never expire)."""
    for frame_id, frame in list(ChromiumFrame._Frames.items()):
        if getattr(frame, "_tab", None) is tab or getattr(frame, "_type", None) != "ChromiumFrame":
            ChromiumFrame._Frames.pop(frame_id, None)


def find_turnstile_checkbox(owner: Any, _depth: int = 0) -> Optional[ChromiumElement]:
    """Recursively search shadow roots (incl. closed) and iframes (incl. cross-origin) for the checkbox."""
    if _depth > 5:
        return None
    # one pierced snapshot exposes closed shadow roots; OOPIF documents need their own target
    root = owner._run_cdp("DOM.getDocument", depth=-1, pierce=True)["root"]
    stack, iframes = [root], []
    while stack:
        node = stack.pop()
        name = node.get("nodeName", "")
        if name == "INPUT" and _attrs(node).get("type") == "checkbox":
            return ChromiumElement(owner, backend_id=node["backendNodeId"])
        if name == "IFRAME" and not node.get("contentDocument"):
            iframes.append(node["backendNodeId"])
        # user-agent shadow roots (img, input, video...) never hold page content
        stack.extend(sr for sr in node.get("shadowRoots", []) if sr.get("shadowRootType") != "user-agent")
        stack.extend(node.get("children", []))
        if node.get("contentDocument"):
            stack.append(node["contentDocument"])
    for backend_id in iframes:
        try:
            frame = _open_frame(owner, backend_id)
            found = find_turnstile_checkbox(frame, _depth + 1)
        except Exception as e:
            logging.debug(f"Skipping iframe {backend_id}: {e}")
            continue
        if found:
            return found
    return None


def click_turnstile(tab: Any, log: Callable[[str], None] = logging.info) -> bool:
    """Click the Turnstile checkbox wherever it is nested. Returns True if a click was sent."""
    try:
        checkbox = find_turnstile_checkbox(tab)
        if checkbox is None:
            return False
        if checkbox.attr("aria-checked") == "true" or checkbox.attr("disabled") is not None:
            return True
        checkbox.click()
        log("Clicked Turnstile checkbox")
        return True
    except Exception as e:
        log(f"Turnstile click failed: {e}")
        return False


def is_bypassed(tab: Any, log: Callable[[str], None] = logging.info) -> bool:
    """Check if the Cloudflare challenge has been cleared (and not a block page)."""
    try:
        if any(marker in (tab.title or "").lower() for marker in INTERACTIVE_TITLES):
            return False
        lowered = tab.html.lower()
        # #131: an interstitial that still carries window._cf_chl_opt is not cleared yet; the
        # "just a moment" title can lag behind the HTML over a slow proxy.
        if CHALLENGE_ACTIVE_MARKER in lowered:
            return False
        if any(marker in lowered for marker in INTERACTIVE_MARKERS):
            return False
        return not any(marker in lowered for marker in BLOCK_MARKERS)
    except Exception as e:
        log(f"Error checking bypass status: {e}")
        return False


def detect_state(html: str, title: str = "") -> str:
    """Classify the page as none / interactive / block.

    Keyword-only classification ("does the page mention cloudflare?") is wrong in both directions:
    every Cloudflare-proxied page carries the jsd beacon script, while localized or widget-only
    interstitials can drop the word entirely. Look for the interstitial's own markers instead.
    """
    lowered_html = (html or "").lower()
    if any(marker in lowered_html for marker in BLOCK_MARKERS):
        return STATE_BLOCK
    if any(marker in (title or "").lower() for marker in INTERACTIVE_TITLES):
        return STATE_INTERACTIVE
    if any(marker in lowered_html for marker in INTERACTIVE_MARKERS):
        return STATE_INTERACTIVE
    return STATE_NONE


def _nav_status(tab: Any, default: int) -> int:
    try:
        return tab.run_js(_NAV_STATUS_JS) or default
    except Exception:
        return default


def solve(tab: Any, url: str, log: Callable[[str], None] = logging.info) -> ChallengeResult:
    """Navigate to URL and clear any Cloudflare challenge, polling fast for the checkbox."""
    status = 200
    try:
        log(f"Navigating to {url}")
        try:
            # never eager: it calls Page.stopLoading and cancels the challenge script (v1?ray=...)
            loaded = tab.get(url, retry=0, timeout=DEFAULT_TIMEOUT_MS / 1000)
            status = _nav_status(tab, status)
        except Exception as nav_err:
            log(f"Navigation failed: {nav_err}")
            return ChallengeResult(False, False, 0, STATE_ERROR)
        # a dead proxy or DNS failure renders Chrome's own error page, which has no challenge in it
        if not loaded or (tab.url or "").startswith("chrome-error://"):
            log(f"Navigation failed (proxy or network error) for {url}")
            return ChallengeResult(False, False, 0, STATE_ERROR)

        try:
            html_content = tab.html
        except Exception:
            # a failed read tells us nothing; never claim success on empty content
            log("Could not read page content -- treating as unconfirmed")
            return ChallengeResult(False, False, status, STATE_ERROR)

        # The page classifies itself: the interstitial is the HTTP response, so this is decidable
        # right away and does not need to poll. This already covers upstream #133's interstitial
        # check: classification uses the interstitial's own markers, not the bare word
        # "cloudflare", so a normal page that mentions Cloudflare (footer, CDN notice) is returned
        # as-is instead of demanding a cf_clearance that never comes.
        state = detect_state(html_content, getattr(tab, "title", "") or "")
        if state == STATE_NONE:
            log("No Cloudflare challenge here -- returning the page as-is")
            return ChallengeResult(True, False, status, STATE_NONE)

        if state == STATE_BLOCK:
            # Polling a block page only burns the challenge timeout and looks like a solver failure.
            log("Cloudflare block page detected -- not retryable")
            return ChallengeResult(False, True, status, STATE_BLOCK)

        log("Cloudflare challenge detected. Polling for the checkbox...")
        deadline = monotonic() + CHALLENGE_TIMEOUT_SECONDS
        next_click = 0.0
        while True:
            if is_bypassed(tab, log):
                log("Cloudflare challenge solved successfully!")
                return ChallengeResult(True, True, _nav_status(tab, status), STATE_INTERACTIVE)
            now = monotonic()
            if now >= deadline:
                break
            # non-interactive challenges auto-resolve; interactive ones need a click
            if now >= next_click and click_turnstile(tab, log):
                next_click = now + CLICK_COOLDOWN_SECONDS
            sleep(CHALLENGE_POLL_SECONDS)

        log("Failed to solve Cloudflare challenge")
        return ChallengeResult(False, True, status, STATE_INTERACTIVE)
    except Exception as e:
        log(f"Error solving Cloudflare challenge: {e}")
        return ChallengeResult(False, False, status, STATE_ERROR)


def _html_length_in_page(tab: Any) -> Optional[int]:
    """Serialized document length without shipping the document over CDP; None if unavailable."""
    try:
        raw = tab.run_js(
            "return 'cfb:' + ((document.documentElement && "
            "document.documentElement.outerHTML.length) || 0);"
        )
    except Exception:
        return None
    if isinstance(raw, str) and raw.startswith("cfb:"):
        try:
            return int(raw[4:])
        except ValueError:
            return None
    return None


def stable_html(tab: Any) -> str:
    """Return the page HTML once its size stops changing, so JS renders deterministically."""
    try:
        tab.wait.doc_loaded(timeout=DEFAULT_TIMEOUT_MS / 1000)
    except Exception:
        pass

    if HTML_SETTLE_STABLE_ROUNDS <= 0 or HTML_SETTLE_POLL_SECONDS <= 0:
        return tab.html

    deadline = monotonic() + HTML_SETTLE_MAX_SECONDS
    current_len = _html_length_in_page(tab) if hasattr(tab, "run_js") else None
    if current_len is not None:
        # Poll just the serialized length (a few bytes per call) and transfer the document
        # once at the end, instead of copying the full HTML over CDP on every settle round.
        stable = 0
        while stable < HTML_SETTLE_STABLE_ROUNDS and monotonic() < deadline:
            sleep(HTML_SETTLE_POLL_SECONDS)
            latest = _html_length_in_page(tab)
            if latest is None:
                break
            stable = stable + 1 if latest == current_len else 0
            current_len = latest
        return tab.html

    # Fallback for lightweight test doubles (and pages whose JS context is gone): compare the
    # actual snapshots, as before.
    html = tab.html
    stable = 0
    while stable < HTML_SETTLE_STABLE_ROUNDS and monotonic() < deadline:
        sleep(HTML_SETTLE_POLL_SECONDS)
        try:
            current = tab.html
        except Exception:
            break
        stable = stable + 1 if len(current) == len(html) else 0
        html = current
    return html


# Large responses are read out of the page in bounded chunks instead of one giant JSON/base64
# blob, so neither the renderer nor the Python process has to hold several copies of the body.
# Payloads up to the inline limit still take the original single round-trip, so small responses
# (the common case) pay no extra latency.
INLINE_TRANSFER_BYTES = 1024 * 1024
TRANSFER_CHUNK_BYTES = 1024 * 1024

# returns a JSON string: run_js hands back objects by reference, strings by value
_FETCH_JS = """
async function(url, maxBytes, inlineMax) {
    const r = await fetch(url, {credentials: 'include', redirect: 'follow'});
    const declared = Number(r.headers.get('content-length') || 0);
    if (declared > maxBytes) {
        try { if (r.body) await r.body.cancel(); } catch (e) {}
        return JSON.stringify({error: 'too large', size: declared});
    }
    const buf = await r.arrayBuffer();
    if (buf.byteLength > maxBytes) return JSON.stringify({error: 'too large', size: buf.byteLength});
    const meta = {status: r.status, type: r.headers.get('content-type'), url: r.url};
    if (buf.byteLength <= inlineMax) {
        const bytes = new Uint8Array(buf);
        let bin = '';
        for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
        meta.body = btoa(bin);
        return JSON.stringify(meta);
    }
    window.__cfbTransfer = {bytes: new Uint8Array(buf), size: buf.byteLength};
    meta.pending = true;
    meta.size = buf.byteLength;
    return JSON.stringify(meta);
}
"""

# Reads [offset, offset+size) out of the buffer parked by the fetch/request helpers and returns
# it base64-encoded as a plain string (no JSON wrapper around the payload).
_READ_TRANSFER_CHUNK_JS = """
function(offset, size) {
    const t = window.__cfbTransfer;
    if (!t) return '';
    const bytes = t.bytes;
    const end = Math.min(bytes.length, offset + size);
    if (offset >= end) return '';
    const parts = [];
    for (let i = offset; i < end; i += 0x8000) {
        parts.push(String.fromCharCode.apply(null, bytes.subarray(i, Math.min(i + 0x8000, end))));
    }
    return btoa(parts.join(''));
}
"""

# Stage a large request body chunk-by-chunk instead of passing one huge base64 argument through
# the DevTools socket. Each chunk is decoded and kept as a Uint8Array; the request helper turns
# the parts into a Blob right before fetch().
_UPLOAD_INIT_JS = "window.__cfbUpload = {parts: [], size: 0};"

_UPLOAD_CHUNK_JS = """
function(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    window.__cfbUpload.parts.push(bytes);
    window.__cfbUpload.size += bytes.length;
    return window.__cfbUpload.size;
}
"""

_CLEAR_TRANSFER_JS = "window.__cfbTransfer = null; window.__cfbUpload = null;"


def _read_pending_body(tab: Any, result: Dict[str, Any]) -> bytes:
    """Pull a chunked body out of the page, then clear the page-side buffer."""
    size = int(result.get("size") or 0)
    if size <= 0:
        return b""
    out = bytearray(size)
    view = memoryview(out)
    offset = 0
    try:
        while offset < size:
            chunk_b64 = tab.run_js(
                _READ_TRANSFER_CHUNK_JS, offset, TRANSFER_CHUNK_BYTES,
                timeout=DEFAULT_TIMEOUT_MS / 1000,
            )
            if isinstance(chunk_b64, dict):
                chunk_b64 = chunk_b64.get("value")
            if not isinstance(chunk_b64, str) or not chunk_b64:
                raise ValueError(f"transfer ended early at {offset}/{size} bytes")
            data = base64.b64decode(chunk_b64)
            if not data:
                raise ValueError(f"transfer returned empty data at {offset}/{size} bytes")
            end = min(offset + len(data), size)
            view[offset:end] = data[:end - offset]
            offset = end
        return bytes(out)
    finally:
        try:
            tab.run_js(_CLEAR_TRANSFER_JS, timeout=5)
        except Exception:
            pass


def _stage_upload(tab: Any, body: bytes) -> None:
    """Feed a large request body into the page in bounded base64 chunks."""
    tab.run_js(_UPLOAD_INIT_JS, timeout=DEFAULT_TIMEOUT_MS / 1000)
    for offset in range(0, len(body), TRANSFER_CHUNK_BYTES):
        chunk = base64.b64encode(body[offset:offset + TRANSFER_CHUNK_BYTES]).decode("ascii")
        tab.run_js(_UPLOAD_CHUNK_JS, chunk, timeout=DEFAULT_TIMEOUT_MS / 1000)


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}/"


def fetch_in_page(tab: Any, url: str, max_bytes: int) -> Dict[str, Any]:
    """Fetch url from inside the page: browser cookies, TLS fingerprint and JS-set state apply."""
    raw = tab.run_js(_FETCH_JS, url, max_bytes, INLINE_TRANSFER_BYTES,
                     timeout=DEFAULT_TIMEOUT_MS / 1000)
    result = json.loads(raw) if isinstance(raw, str) else raw
    if result.get("error"):
        raise ValueError(f"fetch failed: {result['error']} ({result.get('size')} bytes)")
    body = (_read_pending_body(tab, result) if result.get("pending")
            else base64.b64decode(result["body"]))
    return {
        "status_code": result["status"],
        "content_type": result.get("type") or "application/octet-stream",
        "url": result["url"],
        "body": body,
    }


# Same idea as _FETCH_JS, but method/headers/body come from the caller. The browser owns the
# forbidden parts of a request (Cookie, User-Agent, Sec-Fetch-*, Origin, Referer), which is
# exactly why this exists: a replayed request from the page passes site checks that a
# replayed request from curl_cffi cannot (fetch-metadata and TLS are the browser's own).
# Headers travel as a JSON string so DrissionPage never has to serialize a dict argument.
_REQUEST_JS = """
async function(method, url, headersJson, bodyB64, maxBytes, inlineMax, useUpload) {
    const init = {method: method, headers: JSON.parse(headersJson), credentials: 'include', redirect: 'follow'};
    if (useUpload && window.__cfbUpload) {
        init.body = new Blob(window.__cfbUpload.parts);
        window.__cfbUpload = null;
    } else if (bodyB64) {
        const bin = atob(bodyB64);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        init.body = bytes;
    }
    const r = await fetch(url, init);
    const declared = Number(r.headers.get('content-length') || 0);
    if (declared > maxBytes) {
        try { if (r.body) await r.body.cancel(); } catch (e) {}
        return JSON.stringify({error: 'too large', size: declared});
    }
    const buf = await r.arrayBuffer();
    if (buf.byteLength > maxBytes) return JSON.stringify({error: 'too large', size: buf.byteLength});
    const hdrs = {};
    r.headers.forEach((value, key) => { hdrs[key] = value; });
    const meta = {
        status: r.status,
        type: r.headers.get('content-type'),
        url: r.url,
        redirected: r.redirected,
        headers: hdrs,
    };
    if (buf.byteLength <= inlineMax) {
        const bytes = new Uint8Array(buf);
        let bin = '';
        for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
        meta.body = btoa(bin);
        return JSON.stringify(meta);
    }
    window.__cfbTransfer = {bytes: new Uint8Array(buf), size: buf.byteLength};
    meta.pending = true;
    meta.size = buf.byteLength;
    return JSON.stringify(meta);
}
"""


def request_in_page(
    tab: Any,
    method: str,
    url: str,
    headers: Dict[str, str],
    body: Optional[bytes],
    max_bytes: int,
) -> Dict[str, Any]:
    """Send an arbitrary request from inside the solved page (browser cookies, TLS, fetch metadata).

    Redirects are followed on purpose: `redirect: 'manual'` hands back an opaque response whose
    status and Location are unreadable, so a browser-mode mirror reports the document it landed
    on instead of the intermediate 3xx.
    """
    upload = bool(body) and len(body) > INLINE_TRANSFER_BYTES
    payload = "" if upload else (base64.b64encode(body).decode() if body else "")
    try:
        if upload:
            _stage_upload(tab, body)
        raw = tab.run_js(
            _REQUEST_JS, method.upper(), url, json.dumps(headers or {}), payload, max_bytes,
            INLINE_TRANSFER_BYTES, upload,
            timeout=DEFAULT_TIMEOUT_MS / 1000,
        )
        result = json.loads(raw) if isinstance(raw, str) else raw
        if result.get("error"):
            raise ValueError(f"request failed: {result['error']} ({result.get('size')} bytes)")
        response_body = (_read_pending_body(tab, result) if result.get("pending")
                         else base64.b64decode(result["body"]))
    finally:
        if upload:
            try:
                tab.run_js(_CLEAR_TRANSFER_JS, timeout=5)
            except Exception:
                pass
    return {
        "status_code": result["status"],
        "content_type": result.get("type") or "application/octet-stream",
        "url": result["url"],
        "redirected": bool(result.get("redirected")),
        "headers": result.get("headers") or {},
        "body": response_body,
    }


def find_file_url(tab: Any, url: str, log: Callable[[str], None] = logging.info,
                  idle: float = 6, total: float = 25) -> Optional[str]:
    """Navigate to url and return the first non-HTML document it ends up on (a site's own JS gate
    redirecting to a file); None once no new document arrives for `idle` seconds."""
    tab.listen.start(res_type=("Document",))
    try:
        if not solve(tab, url, log).success:
            return None
        deadline = monotonic() + total
        for packet in tab.listen.steps(timeout=idle):  # timeout resets on every packet
            if monotonic() > deadline:
                return None
            response = packet.response
            mime = ((response.headers or {}).get("content-type", "") if response else "").lower()
            if response and response.status == 200 and mime and "text/html" not in mime:
                return packet.url
        return None
    finally:
        try:
            tab.listen.stop()
        except Exception:
            pass
