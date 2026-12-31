import asyncio
import logging
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from functools import partial
from typing import Any, AsyncIterator, Callable, List, Optional, Set

import psutil
from DrissionPage import Chromium, ChromiumOptions

from cf_bypasser.utils.constants import (
    BROWSER_COUNT,
    BROWSER_DISABLE_GPU,
    BROWSER_EXTRA_ARGS,
    BROWSER_MAX_JOBS,
    BRAVE_DOMAINS,
    BROWSER_NO_SANDBOX,
    BROWSER_PATH,
    HEADLESS,
    HIDDEN_DESKTOP,
    LOCALE,
    accept_language,
)

_BRAVE_CANDIDATES = (
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    "/usr/bin/brave-browser",
    "/usr/bin/brave-browser-stable",
    "/opt/brave.com/brave/brave",
    # Windows. %VARS% are expanded at lookup time; the per-user path is what the
    # standalone installer uses, the Program Files ones are machine-wide installs.
    r"%PROGRAMFILES%\BraveSoftware\Brave-Browser\Application\brave.exe",
    r"%PROGRAMFILES(X86)%\BraveSoftware\Brave-Browser\Application\brave.exe",
    r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe",
)

_RELAUNCH_BACKOFF_SECONDS = (1, 2, 4, 8, 16, 30)

# a connect to the freshly spawned browser can lose the race with its DevTools endpoint:
# give it a few independent tries (new port, new profile) before declaring the launch dead
_LAUNCH_ATTEMPTS = 3
_LAUNCH_RETRY_DELAY_SECONDS = 0.5

# websocket-client tunnels ws:// through http_proxy unless the host is whitelisted
_LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")

# auto_port picks a free port then launches; concurrent launches can grab the same one
_launch_lock = threading.Lock()


_headless_ua: Optional[str] = None


def find_brave(explicit: Optional[str] = BROWSER_PATH) -> str:
    if explicit:
        expanded = os.path.expandvars(explicit)
        if not os.path.exists(expanded):
            raise FileNotFoundError(f"CF_BROWSER_PATH does not exist: {explicit}")
        return expanded
    for path in _BRAVE_CANDIDATES:
        expanded = os.path.expandvars(path)
        if os.path.exists(expanded):
            return expanded
    raise FileNotFoundError("Brave browser not found; install it or set CF_BROWSER_PATH")


def _ensure_loopback_bypasses_proxy() -> None:
    """Keep the DevTools WebSocket off the environment's HTTP proxy.

    websocket-client sends every ws:// connect through http_proxy unless the target is listed in
    no_proxy, and the DevTools endpoint is 127.0.0.1. With a proxy exported (system proxy, IDE
    terminal, docker --env-file) the launch then dies in _tunnel the moment that proxy is down,
    busy or refuses CONNECT to loopback: "Connection to remote host was lost". Only loopback is
    exempted here; the proxy env stays in place for every other host.
    """
    for key in ("no_proxy", "NO_PROXY"):
        entries = [e.strip() for e in os.environ.get(key, "").split(",") if e.strip()]
        if "*" in entries:
            return
        missing = [h for h in _LOOPBACK_HOSTS if h not in entries]
        if missing:
            os.environ[key] = ",".join(entries + missing)


def launch_chromium(headless: bool = HEADLESS, browser_path: Optional[str] = None) -> Chromium:
    global _headless_ua
    _ensure_loopback_bypasses_proxy()
    browser_path = browser_path or find_brave()
    browser = _launch(headless, browser_path, _headless_ua if headless else None)
    if headless and _headless_ua is None:
        ua = browser._run_cdp("Browser.getVersion")["userAgent"]
        if "HeadlessChrome" in ua:
            # set at launch so it covers every target, incl. the cross-origin Turnstile iframe
            _headless_ua = ua.replace("HeadlessChrome", "Chrome")
            _quit_browser(browser)
            browser = _launch(headless, browser_path, _headless_ua)
    if headless:
        # Brave opens a New Tab startup page that would otherwise keep a whole renderer
        # process (~100 MB per browser) alive for the browser's entire lifetime. Jobs only
        # ever use their own context tabs, so close it once the browser is attached.
        _close_startup_tabs(browser)
    return browser


def _close_startup_tabs(browser: Any) -> None:
    """Close the startup page(s) Brave opens at launch; never fails the launch."""
    try:
        targets = browser._run_cdp("Target.getTargets").get("targetInfos", [])
    except Exception as e:
        logging.debug(f"Could not list startup targets: {e}")
        return
    for info in targets:
        if info.get("type") not in ("page", "webview"):
            continue
        try:
            browser._run_cdp("Target.closeTarget", targetId=info["targetId"])
        except Exception as e:
            logging.debug(f"Could not close startup target {info.get('targetId')}: {e}")


def browser_args(locale: str) -> List[str]:
    # Brave's telemetry can't be switched off; make its hosts unresolvable instead
    rules = ", ".join(f"MAP {h} ~NOTFOUND" for d in BRAVE_DOMAINS for h in (d, f"*.{d}"))
    args = [
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-dev-shm-usage",
        # STUN over UDP bypasses HTTP/SOCKS proxies and would expose the real IP
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        f"--lang={locale}",
        # plain list: the browser adds the q= weights itself
        f"--accept-lang={accept_language(locale).replace(';q=0.9', '')}",
        f"--host-resolver-rules={rules}",
        # Background services the pool never uses. Turning them off costs nothing functionally
        # (each browser is a disposable scraping context) and avoids extra utility/renderer
        # buffers and background network workers (~15-20 MB per browser, measured).
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-sync",
        "--disable-default-apps",
        "--disable-extensions",
        "--disable-component-extensions-with-background-pages",
        "--disable-client-side-phishing-detection",
        "--disable-domain-reliability",
        "--metrics-recording-only",
        "--no-pings",
        "--disable-breakpad",
        "--disable-crash-reporter",
        "--disable-features=Translate,OptimizationHints,MediaRouter,InterestFeedContentSuggestions,"
        "CalculateNativeWinOcclusion,AutofillServerCommunication,CertificateTransparencyComponentUpdater",
    ]
    if BROWSER_DISABLE_GPU:
        args.append("--disable-gpu")
    args.extend(BROWSER_EXTRA_ARGS)
    return args


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _launch(headless: bool, browser_path: str, user_agent: Optional[str]) -> Chromium:
    """Launch and attach, retrying a failed attach on a fresh port and profile."""
    error: Optional[BaseException] = None
    for attempt in range(_LAUNCH_ATTEMPTS):
        try:
            return _launch_once(headless, browser_path, user_agent)
        except FileNotFoundError:
            raise  # browser binary missing: retrying can't help
        except Exception as e:
            error = e
            if attempt + 1 < _LAUNCH_ATTEMPTS:
                logging.warning(
                    f"Browser launch attempt {attempt + 1}/{_LAUNCH_ATTEMPTS} failed "
                    f"({type(e).__name__}: {e}); retrying on a new port"
                )
                time.sleep(_LAUNCH_RETRY_DELAY_SECONDS * (attempt + 1))
    raise RuntimeError(f"Browser launch failed after {_LAUNCH_ATTEMPTS} attempts: "
                       f"{type(error).__name__}: {error}{_launch_hint(error)}") from error


def _launch_hint(error: Optional[BaseException]) -> str:
    """Turn the common proxy-mangled attach into an actionable message."""
    text = f"{type(error).__name__} {error}".lower()
    if "proxy" in text:
        return (". Hint: the DevTools handshake went through an HTTP proxy. Start the server with "
                "HTTP_PROXY/HTTPS_PROXY unset, or keep 127.0.0.1 in NO_PROXY.")
    return ""


_hidden_desktop_name: Optional[str] = None
_hidden_desktop_handle: Any = None
_hidden_desktop_lock = threading.Lock()


class _SpawnedProcess:
    """Minimal Popen stand-in for a process created via CreateProcessW."""

    def __init__(self, pid: int):
        self.pid = pid


def _ensure_hidden_desktop() -> Optional[str]:
    """Create (once per process) an invisible Windows desktop for headful browsers.

    There is no Xvfb on Windows. A headful browser on its own desktop keeps the real display,
    GPU and UA client hints Cloudflare expects, but its windows and taskbar buttons never
    appear on the user's desktop (windows belong to the desktop of the thread that created them).
    Returns None when unavailable, in which case the caller launches on the current desktop.
    """
    global _hidden_desktop_name, _hidden_desktop_handle
    if os.name != "nt" or not HIDDEN_DESKTOP:
        return None
    if _hidden_desktop_name is not None:
        return _hidden_desktop_name or None
    with _hidden_desktop_lock:
        if _hidden_desktop_name is not None:
            return _hidden_desktop_name or None
        try:
            import ctypes
            from ctypes import wintypes

            user32 = ctypes.windll.user32
            user32.CreateDesktopW.restype = wintypes.HANDLE
            user32.CreateDesktopW.argtypes = [
                wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p,
                wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
            ]
            name = f"cfb-desktop-{os.getpid()}"
            handle = user32.CreateDesktopW(name, None, None, 0, 0x10000000, None)
            if not handle:
                raise OSError(f"CreateDesktopW failed (winerror={ctypes.GetLastError()})")
            _hidden_desktop_handle = handle
            _hidden_desktop_name = name
            logging.info(f"Using hidden Windows desktop for headful browsers: {name}")
        except Exception as e:
            _hidden_desktop_name = ""  # don't retry; fall back to the visible desktop
            logging.warning(f"Hidden desktop unavailable ({e}); browsers will open on the current desktop")
    return _hidden_desktop_name or None


def _create_process_on_desktop(arguments: List[str], desktop: str) -> _SpawnedProcess:
    """Start a process on `desktop` via CreateProcessW (Python's STARTUPINFO has no lpDesktop)."""
    import ctypes
    from ctypes import wintypes

    class STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR), ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR), ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD), ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
            ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD),
        ]

    cmd = subprocess.list2cmdline([str(a) for a in arguments])
    buf = ctypes.create_unicode_buffer(cmd)
    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    si.lpDesktop = desktop
    pi = PROCESS_INFORMATION()
    kernel32 = ctypes.windll.kernel32
    ok = kernel32.CreateProcessW(
        None, buf, None, None, False, 0, None, None,
        ctypes.byref(si), ctypes.byref(pi),
    )
    if not ok:
        err = ctypes.GetLastError()
        if err == 2:  # ERROR_FILE_NOT_FOUND: let DrissionPage try its fallback browser lookup
            raise FileNotFoundError(f"browser executable not found: {arguments[0]}")
        raise OSError(f"CreateProcessW on hidden desktop failed (winerror={err})")
    kernel32.CloseHandle(pi.hThread)
    kernel32.CloseHandle(pi.hProcess)
    return _SpawnedProcess(int(pi.dwProcessId))


def _launch_browser(co: ChromiumOptions, headless: bool) -> Chromium:
    """Launch through DrissionPage; on Windows headful, force the process onto a hidden desktop."""
    desktop = (
        _ensure_hidden_desktop()
        if (not headless and os.name == "nt" and HIDDEN_DESKTOP)
        else None
    )
    if not desktop:
        with _launch_lock:
            return Chromium(co)

    # DrissionPage starts the browser through `Popen` in this module; swap it just for the
    # launch so the process (and its whole child tree) is created on the hidden desktop.
    from DrissionPage._functions import browser as dp_browser

    original_popen = dp_browser.Popen

    def _popen_on_desktop(arguments, **kwargs):
        return _create_process_on_desktop([str(a) for a in arguments], desktop)

    dp_browser.Popen = _popen_on_desktop
    try:
        with _launch_lock:
            return Chromium(co)
    finally:
        dp_browser.Popen = original_popen


def _launch_once(headless: bool, browser_path: str, user_agent: Optional[str]) -> Chromium:
    # our own unique profile dir: every Brave process of this launch carries it in --user-data-dir,
    # so we can always find and kill exactly them (failed launch, unknown pid, hung browser)
    profile = tempfile.mkdtemp(prefix="cfb-brave-")
    co = (ChromiumOptions(read_file=False).set_local_port(_free_port())
          .set_user_data_path(profile).headless(headless).set_browser_path(browser_path))
    if user_agent:
        co.set_user_agent(user_agent)
    for arg in browser_args(LOCALE):
        co.set_argument(arg)
    if BROWSER_NO_SANDBOX or (hasattr(os, "geteuid") and os.geteuid() == 0):
        co.set_argument("--no-sandbox")
    try:
        browser = _launch_browser(co, headless)
    except BaseException:
        # DrissionPage leaves the spawned process running when it can't connect to it
        _kill_profile(profile)
        raise
    browser._cfb_profile = profile
    return browser


def _kill_profile(profile: Optional[str]) -> None:
    """Kill every process launched with this exact profile dir, then remove the dir."""
    if not profile:
        return
    marker = f"--user-data-dir={profile}"
    procs = []
    for proc in psutil.process_iter(["cmdline"]):
        try:
            if marker in (proc.info["cmdline"] or []):
                procs.append(proc)
        except psutil.Error:
            continue
    for proc in procs:
        try:
            proc.kill()
        except psutil.Error:
            pass
    psutil.wait_procs(procs, timeout=5)
    shutil.rmtree(profile, ignore_errors=True)


def _kill_tree(pid: Optional[int]) -> None:
    if not pid:
        return
    try:
        proc = psutil.Process(pid)
        # the pid may have been reused after the browser exited; only ever kill a browser
        name = proc.name().lower()
        if "brave" not in name and "chrom" not in name:
            return
        procs = proc.children(recursive=True) + [proc]
    except psutil.Error:
        return
    for p in procs:
        try:
            p.kill()
        except psutil.Error:
            pass
    psutil.wait_procs(procs, timeout=5)


def _release_driver_caches(browser: Any) -> None:
    """Drop DrissionPage's process-wide references to a browser that was just quit.

    DrissionPage registers every launch in `Chromium._BROWSERS` and `BrowserDriver.BROWSERS`
    and only pops the first when the DevTools socket closes. The `BrowserDriver.BROWSERS` entry
    keeps the dead Chromium object (and its tab/driver bookkeeping) reachable forever, so each
    browser recycle leaked one browser object graph. Clean the registries and leftover
    driver/tab/frame references explicitly; best-effort so cleanup can never fail a request.
    """
    browser_id = getattr(browser, "id", None)
    try:
        from DrissionPage._base.driver import BrowserDriver
        if browser_id is not None:
            BrowserDriver.BROWSERS.pop(browser_id, None)
    except Exception:
        pass
    try:
        from DrissionPage._base.chromium import Chromium
        if browser_id is not None:
            Chromium._BROWSERS.pop(browser_id, None)
    except Exception:
        pass
    try:
        from DrissionPage._pages.chromium_tab import ChromiumTab
        from cf_bypasser.core.challenge import forget_frames

        for tab_id, tab in list(ChromiumTab._TABS.items()):
            if getattr(tab, "_browser", None) is browser:
                try:
                    forget_frames(tab)
                except Exception:
                    pass
                ChromiumTab._TABS.pop(tab_id, None)
    except Exception:
        pass
    # stop any driver whose tab was never cleaned by a target-destroyed event
    for drivers in list((getattr(browser, "_all_drivers", None) or {}).values()):
        for driver in list(drivers):
            try:
                if getattr(driver, "is_running", False):
                    driver.stop()
            except Exception:
                pass
    for driver in list((getattr(browser, "_drivers", None) or {}).values()):
        try:
            if getattr(driver, "is_running", False):
                driver.stop()
        except Exception:
            pass
    for attr in ("_all_drivers", "_drivers", "_frames", "_relation"):
        value = getattr(browser, attr, None)
        if isinstance(value, dict):
            value.clear()
    try:
        dl_mgr = getattr(browser, "_dl_mgr", None)
        if dl_mgr is not None:
            for attr in ("_tab_missions", "_flags", "_waiting_tab"):
                value = getattr(dl_mgr, attr, None)
                if isinstance(value, (dict, set)):
                    value.clear()
    except Exception:
        pass


def _quit_browser(browser: Any) -> None:
    """Close the browser; never raises and never leaves its process tree behind."""
    pid = getattr(browser, "process_id", None)
    profile = getattr(browser, "_cfb_profile", None)
    try:
        browser.quit(timeout=5, force=True, del_data=True)
    except Exception as e:
        logging.warning(f"Browser quit failed: {e}")
    if profile:
        _kill_profile(profile)
    else:
        _kill_tree(pid)
    _release_driver_caches(browser)


class BrowserSlot:
    def __init__(self, index: int, browser: Any):
        self.index = index
        self.browser = browser
        self.jobs = 0
        self.poisoned = False
        self.state = "idle"

    def is_alive(self) -> bool:
        try:
            return bool(self.browser.states.is_alive)
        except Exception:
            return False


class BrowserPool:
    """N long-lived browsers; each job leases one exclusively."""

    def __init__(
        self,
        size: int = BROWSER_COUNT,
        launcher: Optional[Callable[[], Any]] = None,
        max_jobs: int = BROWSER_MAX_JOBS,
    ):
        if size < 1:
            raise ValueError("browser pool size must be >= 1")
        self._size = size
        self._launcher = launcher or partial(launch_chromium)
        self._max_jobs = max_jobs
        self._slots: List[BrowserSlot] = []
        self._idle: Optional[asyncio.Queue] = None
        self._bg: Set[asyncio.Task] = set()
        self._stopped = False
        self._stop_event: Optional[asyncio.Event] = None
        # own threads: a leased browser must never wait behind launches/quits for a worker thread
        self.executor = ThreadPoolExecutor(max_workers=size + 4, thread_name_prefix="cfb-browser")

    @property
    def size(self) -> int:
        return self._size

    @property
    def started(self) -> bool:
        return self._idle is not None

    async def run(self, fn: Callable, *args: Any) -> Any:
        """Run blocking DrissionPage work on the pool's own threads."""
        return await asyncio.get_running_loop().run_in_executor(self.executor, fn, *args)

    async def start(self) -> None:
        self._idle = asyncio.Queue()
        self._stop_event = asyncio.Event()
        launched: List[Any] = []
        try:
            for _ in range(self._size):
                launched.append(await self.run(self._launcher))
        except BaseException:
            for browser in launched:
                await self.run(_quit_browser, browser)
            self._idle = None
            raise
        for i, browser in enumerate(launched):
            slot = BrowserSlot(i, browser)
            self._slots.append(slot)
            self._idle.put_nowait(slot)
        logging.info(f"Browser pool started with {self._size} browsers")

    async def acquire(self) -> BrowserSlot:
        """Lease one slot and keep it until `release`. Used by long-lived pinned sessions."""
        if self._idle is None:
            raise RuntimeError("browser pool not started")
        slot = await self._idle.get()
        slot.state = "busy"
        return slot

    def release(self, slot: BrowserSlot) -> None:
        """Hand a slot back; a poisoned/dead/over-used slot is restarted instead of reused."""
        self._release(slot)

    @asynccontextmanager
    async def lease(self) -> AsyncIterator[BrowserSlot]:
        slot = await self.acquire()
        try:
            yield slot
        finally:
            self.release(slot)

    def _needs_restart(self, slot: BrowserSlot) -> bool:
        return (slot.poisoned or slot.jobs >= self._max_jobs or not slot.is_alive()
                or getattr(slot.browser, "_cfb_dirty", False))

    def _release(self, slot: BrowserSlot) -> None:
        if self._stopped:
            return
        slot.jobs += 1
        if self._needs_restart(slot):
            slot.state = "restarting"
            task = asyncio.get_running_loop().create_task(self._restart(slot))
            self._bg.add(task)
            task.add_done_callback(self._bg.discard)
            return
        slot.state = "idle"
        self._idle.put_nowait(slot)

    async def _restart(self, slot: BrowserSlot) -> None:
        reason = "poisoned" if slot.poisoned else ("recycled" if slot.jobs >= self._max_jobs else "dead/dirty")
        logging.info(f"Restarting browser {slot.index} ({reason})")
        await self.run(_quit_browser, slot.browser)
        attempt = 0
        while not self._stopped:
            try:
                # not cancelled by stop(): a browser launched here is always either pooled or quit
                browser = await self.run(self._launcher)
            except Exception as e:
                delay = _RELAUNCH_BACKOFF_SECONDS[min(attempt, len(_RELAUNCH_BACKOFF_SECONDS) - 1)]
                logging.error(f"Relaunching browser {slot.index} failed: {e}; retrying in {delay}s")
                attempt += 1
                try:
                    await asyncio.wait_for(self._stop_event.wait(), delay)
                except asyncio.TimeoutError:
                    pass
                continue
            slot.browser = browser
            if self._stopped:
                await self.run(_quit_browser, browser)
                return
            slot.jobs = 0
            slot.poisoned = False
            slot.state = "idle"
            self._idle.put_nowait(slot)
            return

    async def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        if self._stop_event is not None:
            self._stop_event.set()
        # let in-flight relaunches finish so their browser gets quit instead of orphaned
        await asyncio.gather(*list(self._bg), return_exceptions=True)
        await asyncio.gather(*(self.run(_quit_browser, s.browser) for s in self._slots))
        self.executor.shutdown(wait=False)
        logging.info("Browser pool stopped")

    def stats(self) -> dict:
        browsers = []
        for s in self._slots:
            pid = None if s.state == "restarting" else getattr(s.browser, "process_id", None)
            browsers.append({"index": s.index, "state": s.state, "jobs": s.jobs, "pid": pid})
        count = lambda state: sum(1 for b in browsers if b["state"] == state)  # noqa: E731
        return {
            "total": self._size,
            "available": count("idle"),
            "busy": count("busy"),
            "restarting": count("restarting"),
            "browsers": browsers,
        }
