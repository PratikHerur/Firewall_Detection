"""
app_test.py

Application test: does the site actually WORK in a real browser, not just
answer on port 443?

A web page pulls in many other pieces (scripts, images, videos, logins, APIs),
often from other domains. A network can block just one of them: the page opens,
but the video never plays or the login button does nothing. This test opens
each site in a real (headless) Chromium browser and records every piece that
failed to load and why.

Results (column app_result):
    LOADED                - the page loaded and every piece loaded too
    LOADED_WITH_FAILURES  - the page loaded, but some pieces failed (see the
                            app_failed_* columns). Compare with another network:
                            some failures (ads, trackers) happen everywhere.
    HTTP_ERROR_<code>     - the page answered with an error (e.g. 403)
    FAILED_<reason>       - the page itself didn't load; reason is the browser's
                            own error, e.g. FAILED_ERR_CONNECTION_RESET,
                            FAILED_ERR_NAME_NOT_RESOLVED, FAILED_ERR_CERT_AUTHORITY_INVALID
    TIMEOUT               - the page didn't finish loading in time
    NOT_AVAILABLE         - Playwright or its browser isn't installed (see below)

Other columns:
    app_main_status       HTTP status of the page
    app_final_url         where the page ended up (a login portal or block page shows here)
    app_left_site         "yes" if it ended up on a different site
    app_title             the page title
    app_load_ms           time until the page finished loading
    app_requests          how many pieces the page asked for
    app_failed            how many of them failed
    app_failed_types      what kinds failed, e.g. "media:2;script:1"  (media = video/audio)
    app_failed_domains    which domains they came from (most failures first)
    app_failed_errors     why, e.g. "ERR_CONNECTION_RESET:2;ERR_TIMED_OUT:1"

Failures caused by the browser itself, not the network, are not counted:
ERR_ABORTED (the browser cancelled the request), and the browser's own security
rules: ERR_BLOCKED_BY_ORB, ERR_BLOCKED_BY_RESPONSE, ERR_BLOCKED_BY_CSP and
ERR_BLOCKED_BY_CLIENT. They happen the same way on every network.

Setup (once; works on Windows, macOS and Linux, Intel/AMD or ARM):
    python -m pip install playwright
    python -m playwright install chromium
  (Linux only, if the browser complains about missing libraries:
    python -m playwright install-deps chromium)

What main.py calls (only with --app):
    tester = AppTester();  tester.check(domain) -> {"data": {APP_COLUMNS}};  tester.close()

Standalone:  python app_test.py <domain> [<domain> ...]
"""

import re
import time
from collections import Counter
from urllib.parse import urlsplit

NAV_TIMEOUT_MS = 30000     # give the page this long to load
SETTLE_MS = 4000           # then wait this long for videos, APIs etc. to start
MAX_LISTED = 8             # how many domains / types / errors to list

# Failures that come from the browser itself, not the network (same on every network)
BROWSER_SIDE = ("ERR_ABORTED", "ERR_BLOCKED_BY_ORB", "ERR_BLOCKED_BY_RESPONSE",
                "ERR_BLOCKED_BY_CSP", "ERR_BLOCKED_BY_CLIENT")

APP_COLUMNS = [
    "app_result", "app_main_status", "app_final_url", "app_left_site", "app_title",
    "app_load_ms", "app_requests", "app_failed", "app_failed_types",
    "app_failed_domains", "app_failed_errors",
]

INSTALL_HELP = ("python -m pip install playwright   then   python -m playwright install chromium")


def _host(url):
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _base(host):
    """'www.youtube.com' -> 'youtube.com', 'm.bbc.co.uk' -> 'bbc.co.uk' (rough, good enough)."""
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "ac", "org", "net", "gov", "edu"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _top(counter):
    return ";".join(f"{k}:{v}" for k, v in counter.most_common(MAX_LISTED))


class AppTester:
    """Opens one browser for the whole run; each site gets a fresh, private window."""

    def __init__(self):
        self.available = False
        self.problem = ""
        self._pw = self._browser = None
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.problem = "Playwright isn't installed. Install it with: " + INSTALL_HELP
            return
        try:
            self._pw = sync_playwright().start()
            self._browser = self._pw.chromium.launch(headless=True)
            self.available = True
        except Exception as exc:
            first = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
            self.problem = f"The browser couldn't start ({first}). Install it with: {INSTALL_HELP}"
            self.close()

    def check(self, domain, url=None):
        data = {c: "" for c in APP_COLUMNS}
        if not self.available:
            data["app_result"] = "NOT_AVAILABLE"
            return {"data": data}

        url = url or f"https://{domain}/"
        requests, failed = [0], []

        context = self._browser.new_context()
        page = context.new_page()
        page.on("request", lambda r: requests.__setitem__(0, requests[0] + 1))
        page.on("requestfailed", lambda r: failed.append(
            (r.url, r.resource_type, (r.failure or "").strip())))

        start = time.perf_counter()
        response, nav_error, timed_out = None, None, False
        try:
            response = page.goto(url, wait_until="load", timeout=NAV_TIMEOUT_MS)
        except Exception as exc:
            name = type(exc).__name__
            msg = str(exc)
            if "Timeout" in name or "Timeout" in msg.split("\n")[0]:
                timed_out = True
            else:
                m = re.search(r"net::(ERR_[A-Z0-9_]+)", msg)
                nav_error = m.group(1) if m else (msg.strip().splitlines()[0][:60] if msg.strip() else name)
        load_ms = round((time.perf_counter() - start) * 1000)
        if nav_error is None:
            try:
                page.wait_for_timeout(SETTLE_MS)
            except Exception:
                pass

        try:
            final_url = page.url
            title = page.title() if nav_error is None else ""
            if timed_out and url in title:      # the browser's own "Loading ..." placeholder
                title = ""
        except Exception:
            final_url, title = url, ""
        try:
            context.close()
        except Exception:
            pass

        # Ignore failures the browser caused itself (cancelled requests, its own security rules)
        real = [(u, t, e) for (u, t, e) in failed if not any(b in e for b in BROWSER_SIDE)]
        errors = Counter(re.sub(r"^net::", "", e) or "unknown" for _, _, e in real)

        data.update({
            "app_main_status": response.status if response else "",
            "app_final_url": final_url if final_url not in ("about:blank", "") else "",
            "app_title": " ".join((title or "").split())[:120],
            "app_load_ms": load_ms if nav_error is None else "",
            "app_requests": requests[0],
            "app_failed": len(real),
            "app_failed_types": _top(Counter(t for _, t, _ in real)),
            "app_failed_domains": _top(Counter(_host(u) for u, _, _ in real if _host(u))),
            "app_failed_errors": _top(errors),
        })
        final_host = _host(data["app_final_url"])
        if final_host:
            data["app_left_site"] = "yes" if _base(final_host) != _base(_host(url)) else ""

        if nav_error:
            data["app_result"] = f"FAILED_{nav_error}"
        elif timed_out:
            data["app_result"] = "TIMEOUT"
        elif response is not None and response.status >= 400:
            data["app_result"] = f"HTTP_ERROR_{response.status}"
        elif real:
            data["app_result"] = "LOADED_WITH_FAILURES"
        else:
            data["app_result"] = "LOADED"
        return {"data": data}

    def close(self):
        for thing, method in ((self._browser, "close"), (self._pw, "stop")):
            if thing is not None:
                try:
                    getattr(thing, method)()
                except Exception:
                    pass
        self._browser = self._pw = None
        self.available = False


if __name__ == "__main__":
    import json
    import sys

    domains = sys.argv[1:] or [input("Domain: ").strip()]
    tester = AppTester()
    if not tester.available:
        print(tester.problem)
        sys.exit(1)
    try:
        for d in domains:
            print(json.dumps({d: tester.check(d)["data"]}, indent=4))
    finally:
        tester.close()
