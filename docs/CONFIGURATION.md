# Configuration

All runtime configuration is via environment variables. Every variable is optional and falls back to the default shown below. Set them before starting `server.py` (or in your Docker/compose `environment:` block).

## Authentication

| Variable | Default | Description |
|---|---|---|
| `CF_AUTH_TOKEN` | unset (off) | When set, every request (all endpoints, mirroring, `/browsers`, the API docs) must send `x-auth-token: <value>` or gets `401`. Same as `server.py --auth-token`. The header is never forwarded to mirrored sites. Leave unset to keep the server open, e.g. on a private network. |

## Caching (off by default)

By default clearance cookies are cached: they are reused (in memory and in `cf_cookie_cache.json`) until they expire, and request mirroring reuses one HTTP session per host, so repeated requests to the same site skip the browser solve. Disable caching with `--no-cache` (`CF_CACHE_ENABLED=false`) to solve the challenge in a fresh browser context for every request and use a fresh HTTP session per request, so no cookies carry over between requests or clients.

| Variable | Default | Description |
|---|---|---|
| `CF_CACHE_ENABLED` | `true` | Cache clearance cookies (in memory and in `cf_cookie_cache.json`) and reuse mirror sessions. Disable with `server.py --no-cache`. `/cache/stats` and `/cache/clear` work either way. |
| `CF_COOKIE_TTL_MINUTES` | `29` | How long generated Cloudflare clearance cookies are cached before they're considered expired and regenerated. Only used when caching is enabled. Cloudflare `cf_clearance` cookies are short-lived, so keep this under ~30 minutes. |

## Proxy exit-IP check

A rotating residential proxy can change its exit IP unexpectedly, which invalidates the `cf_clearance` cookie bound to the old IP. When enabled, the bypasser checks the proxy's current exit IP on each cache hit and, if it changed since the cookies were generated, invalidates the cache immediately and regenerates. Disabled by default (adds one HTTP request per cache hit when on).

| Variable | Default | Description |
|---|---|---|
| `CF_IP_CHECK_ENABLED` | `false` | Enable the exit-IP check. Accepts `1`/`true`/`yes`/`on`. |
| `CF_IP_CHECK_URL` | `https://api.ipify.org` | Endpoint that echoes the caller's IP as plain text. The request is made through the active proxy. |
| `CF_IP_CHECK_TIMEOUT` | `10` | Timeout in seconds for the exit-IP request. |

## Concurrency & resources

| Variable | Default | Description |
|---|---|---|
| `CF_BROWSERS` | `3` | Number of Brave processes kept running and reused (per worker). Each request borrows one; extra requests queue. Same as `server.py --browsers N`. |
| `CF_BROWSER_MAX_JOBS` | `200` | A browser is restarted after serving this many requests, to keep memory in check. |
| `CF_JOB_TIMEOUT` | `120` | Seconds one request may hold a browser. On timeout the browser is killed and relaunched. |
| `CF_CHALLENGE_TIMEOUT` | `30` | Seconds to keep polling/clicking the Turnstile checkbox before giving up. |
| `CF_TURNSTILE_TIMEOUT` | `30` | Seconds to wait for Turnstile token generation before timing out. |
| `CF_TURNSTILE_POLL` | `0.2` | Interval in seconds between status checks when solving Turnstile. |
| `CF_MIRROR_MAX_RETRIES` | `2` | Extra attempts for a mirrored request after a 403 or network error. |
| `CF_MIRROR_RETRY_DELAY` | `0.5` | Seconds to wait between mirror retries; raise it to avoid hammering a site. |
| `CF_MAX_SESSIONS` | `128` | Maximum number of cached `curl_cffi` mirror sessions (LRU, one per `hostname:proxy:fingerprint`). The least-recently-used session is closed and evicted past this limit. |

## Request mirroring

The browser solves the challenge, but the replayed request is sent by `curl_cffi` — so the TLS/HTTP2 fingerprint must be one the target zone accepts. `safari` is the default because it passed every site measured (`jable.tv`, `missav.ws`, `x999x.me`, `javday`, `javrate`) while `chrome` was challenged by several; no site preferred `chrome`.

| Variable | Default | Description |
|---|---|---|
| `CF_IMPERSONATE` | `safari` | `curl_cffi` impersonation target for replayed requests (`safari`, `chrome`, `chrome136`, `firefox133`, …). Override per request with the `x-impersonate` header; that header is never forwarded to the mirrored site. |
| `CF_SSRF_DNS_CHECK` | `true` | Pre-resolve hostnames to reject targets that point at private/internal IPs. Ignored for requests that specify a proxy, since the proxy — not this host — resolves and dials the name, making the local answer meaningless (behind a censored or fake-ip resolver it is often a planted address that would reject perfectly safe sites). Set to `false` to skip the DNS check entirely; IP literals are always checked. |

## Browser (Brave via DrissionPage)

| Variable | Default | Description |
|---|---|---|
| `CF_BROWSER_PATH` | auto-detect | Path to the Brave executable. When unset, the standard macOS/Linux install locations are tried; startup fails if Brave isn't found. |
| `CF_HEADLESS` | `false` | Run Brave headless. Same as `server.py --headless`. Headless is blocked by Cloudflare: on real challenge pages the checkbox is clicked and the widget keeps spinning without clearing (tested on 1080xin.com, nopecha.com/demo/cloudflare and scrapingcourse.com; Brave 159 and Edge 159 both fail). Fingerprint tweaks were also measured and do not help: `--headless=new`, GPU, CDP UA-CH metadata, matching screen/window size, `--enable-lcd-text`, `--disable-blink-features=AutomationControlled`, and JS overrides for UA-CH/screen/hardware/canvas. Leave it off; the container runs headful under Xvfb, and on Windows headful automatically runs on a hidden desktop (see `CF_HIDDEN_DESKTOP`). |
| `CF_HIDDEN_DESKTOP` | `true` on Windows, `false` elsewhere | Keep headful browsers on a separate, invisible Windows desktop (`CreateDesktop` + `STARTUPINFO.lpDesktop`): no browser window or taskbar entry appears on the user's desktop, while the page still sees the real display, GPU and UA client hints that Cloudflare accepts. Ignored with `--headless` and on macOS/Linux. Set to `false` to show the window while debugging. |
| `CF_LOCALE` | `en-US` | Browser language (`--lang`/`Accept-Language`) and the `Accept-Language` sent by request mirroring. Match it to your proxy's region. |
| `CF_HTML_SETTLE_POLL` | `0.5` | Seconds between HTML snapshots while `/html` waits for the page to stop changing. |
| `CF_HTML_SETTLE_STABLE_ROUNDS` | `2` | Identical snapshots in a row needed before `/html` returns. |
| `CF_HTML_SETTLE_MAX` | `10` | Longest `/html` waits for the page to settle, in seconds. |
| `CF_FETCH_MAX_BYTES` | `52428800` | Largest response `/fetch` returns (50 MB). |
| `CF_BROWSER_NO_SANDBOX` | `false` (`true` in Docker) | Pass `--no-sandbox`; needed inside containers under Docker's default seccomp profile. Applied automatically when running as root. The browser loads URLs your clients choose, so treat the container as untrusted: it runs as a non-root user and holds no secrets, and you can re-enable the sandbox by running with a seccomp profile that allows user namespaces and setting this to `false`. |
| `CF_BROWSER_DISABLE_GPU` | `false` | Optional extra memory saving: pass `--disable-gpu`. Measured ~60 MB less per browser (the GPU process shrinks), but it changes software rendering/WebGL details, so it is opt-in and worth re-testing against the sites you scrape. |
| `CF_BROWSER_EXTRA_ARGS` | unset | Extra Chromium/Brave switches, shell-split (e.g. `--renderer-process-limit=1`). Useful for tuning memory versus isolation; no validation is applied. |
| `PORT` | `8000` | Port the server listens on (same as `--port`); the Docker healthcheck follows it. |

Brave's own telemetry/update hosts (`brave.com`, `bravesoftware.com`, `brave.software` and their subdomains) are always blocked: unresolvable in the browser and refused by the proxy relay. Brave's telemetry can't be disabled any other way. As a consequence, Brave's own websites can't be scraped.

### Memory footprint

Most resident memory is Brave itself. A pool of 3 headless browsers idles at roughly 1.0 GB total (≈325 MB per browser) plus the Python process, where the same pool formerly sat at ≈490 MB per browser:

- **Startup tab closed** after attach. Brave otherwise keeps a `chrome://newtab` renderer alive for the whole browser lifetime (≈100–130 MB per browser); the pool only ever uses its own disposable context tabs. Doing this does not change page behaviour or add per-request latency.
- **Unused background services disabled** in `browser_args` (sync, component updates, background networking, extensions, crash reporting, translate/optimization hints, etc.), saving ≈15–20 MB per browser with no effect on challenge solving.
- **Bounded transfers**: `/fetch`, browser-mode mirrors and large request bodies (> 1 MiB) move through the DevTools channel in 1 MiB chunks instead of one JSON+base64 blob. For a 20 MB `/fetch` this cuts the peak Python RSS increase from ≈130 MB to ≈45 MB and the browser-tree peak by roughly 300 MB; responses ≤ 1 MiB keep the original single round-trip, and large transfers complete within a few percent of the single-shot time.
- **Recycle leak fixed**: quitting/recycling a browser now also clears DrissionPage's process-wide `BrowserDriver.BROWSERS`/tab/frame registries, which otherwise retained a dead `Chromium` object graph on every browser restart; the in-flight cookie-solve lock registry and `/cache/clear` pinned-session state are also bounded/usable after clearing.
- The Docker image sets `MALLOC_ARENA_MAX=2` (glibc) so the many-threaded Python process does not retain per-arena heap after large buffers are freed. When running `server.py` directly on Linux, export `MALLOC_ARENA_MAX=2` before starting it for the same effect.

If you need an even smaller footprint, `CF_BROWSER_DISABLE_GPU=1` saves another ≈60 MB per browser; `CF_BROWSER_EXTRA_ARGS="--renderer-process-limit=1"` trades some process isolation for a few tens of MB per active page. Both are opt-in because they may affect rendering characteristics or crash isolation.

## Proxies

Every request runs in its own disposable browser context, so each request can use a different proxy (`proxy=` query param or `x-proxy` header) without restarting the browser. Plain `http://host:port` proxies are handed to the browser directly; proxies with credentials (`http://user:pass@host:port`) and SOCKS proxies go through a small relay on `127.0.0.1`, because the browser can't authenticate per-context proxies itself. A request with an invalid or unreachable proxy fails; it never falls back to a direct connection.

The environment's `HTTP_PROXY`/`HTTPS_PROXY` are not used to proxy the browser, and they also must not be used for the DevTools socket: `websocket-client` would tunnel it through that proxy, so a proxy that is down or refuses `CONNECT` to loopback makes the browser launch fail with `WebSocketProxyException: Connection to remote host was lost`. The launcher therefore adds `localhost`, `127.0.0.1` and `::1` to `no_proxy` before every launch; if start-up still dies this way, start the server with those variables unset.

## Example

```bash
export CF_COOKIE_TTL_MINUTES=20
export CF_IP_CHECK_ENABLED=true
python server.py --browsers 8
```
