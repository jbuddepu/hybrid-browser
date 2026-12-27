"""Headless Google Chrome fallback engine adapter."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from hybrid_browser.engines._proc import detect_blocked_page, detect_blocked_status, run_with_metrics
from hybrid_browser.models import FetchResult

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
    """Render a URL in headless Chrome and convert the DOM to Markdown."""
    if not os.path.exists(DEFAULT_CHROME_BIN):
        return FetchResult(
            url=url,
            ok=False,
            engine="chrome",
            status="error",
            error=f"Chrome binary not found at {DEFAULT_CHROME_BIN}",
            attempts=["chrome"],
        )

    proc = run_with_metrics(
        [
            DEFAULT_CHROME_BIN,
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--disable-extensions",
            "--dump-dom",
            url,
        ],
        timeout_s=timeout_s,
    )
    if proc.timed_out or proc.returncode != 0:
        combined = f"{proc.stderr}\n{proc.stdout}".strip()
        blocked_code = detect_blocked_status(combined)
        return FetchResult(
            url=url,
            ok=False,
            engine="chrome",
            status="blocked" if blocked_code else "error",
            http_status=blocked_code,
            error=combined or f"exit {proc.returncode}",
            elapsed_ms=proc.elapsed_ms,
            peak_rss_mb=proc.peak_rss_mb,
            attempts=["chrome"],
        )

    html = proc.stdout.strip()
    if not html:
        return FetchResult(
            url=url,
            ok=False,
            engine="chrome",
            status="error",
            error="empty DOM output",
            elapsed_ms=proc.elapsed_ms,
            peak_rss_mb=proc.peak_rss_mb,
            attempts=["chrome"],
        )

    md_text = _html_to_markdown(html)
    blocked_code = detect_blocked_page(md_text)
    if blocked_code:
        return FetchResult(
            url=url,
            ok=False,
            engine="chrome",
            status="blocked",
            http_status=blocked_code,
            error=f"HTTP {blocked_code} block page",
            elapsed_ms=proc.elapsed_ms,
            peak_rss_mb=proc.peak_rss_mb,
            attempts=["chrome"],
        )
    return FetchResult(
        url=url,
        ok=bool(md_text),
        engine="chrome",
        status="ok" if md_text else "error",
        markdown=md_text,
        html=html,
        error="" if md_text else "empty markdown output",
        elapsed_ms=proc.elapsed_ms,
        peak_rss_mb=proc.peak_rss_mb,
        attempts=["chrome"],
    )
