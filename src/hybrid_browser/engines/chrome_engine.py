"""Headless Google Chrome fallback engine adapter."""

from __future__ import annotations

import os
import resource
import shutil
import subprocess
import sys
import time
from pathlib import Path

from hybrid_browser.engines._proc import detect_blocked_page, detect_blocked_status, is_challenge_page
from hybrid_browser.models import FetchResult
from hybrid_browser.proxy import SSRFSafeProxy
from hybrid_browser.safety import (
    HARDENING_INIT_SCRIPT,
    UnsafeURLError,
    install_playwright_safety_route,
    validate_public_url,
)

DEFAULT_CHROME_BIN = os.environ.get(
    "CHROME_BIN",
    shutil.which("google-chrome")
    or shutil.which("chromium")
    or "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
)
_LOCAL_SCRAPLING_PY = Path.home() / ".local/share/scrapling-env/bin/python"
DEFAULT_SCRAPLING_PYTHON = os.environ.get(
    "SCRAPLING_PYTHON",
    str(_LOCAL_SCRAPLING_PY) if _LOCAL_SCRAPLING_PY.exists() else sys.executable,
)

_CLEAN_MD_SCRIPT = """
import sys
from bs4 import BeautifulSoup
from markdownify import markdownify as md

soup = BeautifulSoup(sys.stdin.read(), "lxml")
for tag in soup(["script", "style", "noscript", "svg", "iframe"]):
    tag.decompose()
sys.stdout.write(md(str(soup), heading_style="ATX").strip())
"""


def _html_to_markdown(html: str) -> str:
    """Strip non-content tags and convert HTML to Markdown."""
    proc = subprocess.run(
        [DEFAULT_SCRAPLING_PYTHON, "-c", _CLEAN_MD_SCRIPT],
        input=html,
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    return html.strip()


def fetch_with_chrome(url: str, *, timeout_s: float = 25.0) -> FetchResult:
    """Render a URL in headless Chrome with redirect/subresource SSRF blocking."""
    start = time.perf_counter()
    try:
        safe_url = validate_public_url(url)
    except UnsafeURLError as exc:
        return FetchResult(
            url=url,
            ok=False,
            engine="chrome",
            status="blocked",
            error=str(exc),
            elapsed_ms=(time.perf_counter() - start) * 1000.0,
            attempts=["chrome"],
        )

    if not os.path.exists(DEFAULT_CHROME_BIN):
        return FetchResult(
            url=url,
            ok=False,
            engine="chrome",
            status="error",
            error=f"Chrome binary not found at {DEFAULT_CHROME_BIN}",
            attempts=["chrome"],
        )

    from playwright.sync_api import sync_playwright

    blocked_reason: list[str] = []
    http_status: int | None = None
    html = ""
    try:
        with SSRFSafeProxy() as proxy, sync_playwright() as pw:
            browser = pw.chromium.launch(
                executable_path=DEFAULT_CHROME_BIN,
                headless=True,
                args=[
                    "--disable-gpu",
                    "--no-first-run",
                    "--disable-extensions",
                    f"--proxy-server={proxy.url}",
                    "--proxy-bypass-list=<-loopback>",
                    "--force-webrtc-ip-handling-policy",
                    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
                ],
            )
            try:
                ctx = browser.new_context(service_workers="block")
                ctx.add_init_script(HARDENING_INIT_SCRIPT)
                page = ctx.new_page()
                install_playwright_safety_route(page, on_blocked=blocked_reason.append)
                resp = page.goto(safe_url, wait_until="domcontentloaded", timeout=int(timeout_s * 1000))
                if resp is not None:
                    http_status = resp.status
                if page.url and page.url != "about:blank":
                    validate_public_url(page.url)
                if not blocked_reason:
                    html = page.content()
            finally:
                browser.close()
    except UnsafeURLError as exc:
        blocked_reason.append(str(exc))
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if blocked_reason:
            return FetchResult(
                url=url,
                ok=False,
                engine="chrome",
                status="blocked",
                error=blocked_reason[0],
                elapsed_ms=elapsed_ms,
                attempts=["chrome"],
            )
        msg = str(exc)
        blocked_code = detect_blocked_status(msg)
        return FetchResult(
            url=url,
            ok=False,
            engine="chrome",
            status="blocked" if blocked_code else "error",
            http_status=blocked_code,
            error=msg,
            elapsed_ms=elapsed_ms,
            attempts=["chrome"],
        )

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    peak_rss_mb = round(rss / ((1024.0 * 1024.0) if sys.platform == "darwin" else 1024.0), 2)

    if blocked_reason:
        return FetchResult(
            url=url,
            ok=False,
            engine="chrome",
            status="blocked",
            error=blocked_reason[0],
            elapsed_ms=elapsed_ms,
            peak_rss_mb=peak_rss_mb,
            attempts=["chrome"],
        )

    if http_status in (401, 403, 429):
        return FetchResult(
            url=url,
            ok=False,
            engine="chrome",
            status="blocked",
            http_status=http_status,
            error=f"HTTP {http_status}",
            elapsed_ms=elapsed_ms,
            peak_rss_mb=peak_rss_mb,
            attempts=["chrome"],
        )

    html = html.strip()
    if not html:
        return FetchResult(
            url=url,
            ok=False,
            engine="chrome",
            status="error",
            http_status=http_status,
            error="empty DOM output",
            elapsed_ms=elapsed_ms,
            peak_rss_mb=peak_rss_mb,
            attempts=["chrome"],
        )

    md_text = _html_to_markdown(html)
    blocked_code = detect_blocked_page(md_text)
    if blocked_code or is_challenge_page(md_text, html):
        return FetchResult(
            url=url,
            ok=False,
            engine="chrome",
            status="blocked",
            http_status=blocked_code or http_status,
            error=f"HTTP {blocked_code} block page" if blocked_code else "challenge page detected",
            elapsed_ms=elapsed_ms,
            peak_rss_mb=peak_rss_mb,
            attempts=["chrome"],
        )
    return FetchResult(
        url=url,
        ok=bool(md_text),
        engine="chrome",
        status="ok" if md_text else "error",
        http_status=http_status,
        markdown=md_text,
        html=html,
        error="" if md_text else "empty markdown output",
        elapsed_ms=elapsed_ms,
        peak_rss_mb=peak_rss_mb,
        attempts=["chrome"],
    )
