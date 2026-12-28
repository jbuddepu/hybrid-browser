"""Scrapling engine adapter (HTTP + clean Markdown extraction)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from hybrid_browser.engines._proc import detect_blocked_status, run_with_metrics
from hybrid_browser.models import FetchResult

_LOCAL_SCRAPLING_PY = Path.home() / ".local/share/scrapling-env/bin/python"
DEFAULT_SCRAPLING_PYTHON = os.environ.get(
    "SCRAPLING_PYTHON",
    str(_LOCAL_SCRAPLING_PY) if _LOCAL_SCRAPLING_PY.exists() else sys.executable,
)

_SCRAPLING_SCRIPT = """
import sys
from bs4 import BeautifulSoup
from scrapling.fetchers import Fetcher
from markdownify import markdownify as md

url = sys.argv[1]
timeout_s = float(sys.argv[2]) if len(sys.argv) > 2 else 15.0
page = Fetcher.get(url, timeout=timeout_s)
status = getattr(page, "status", 200)
if status and int(status) >= 400:
    sys.stderr.write(f"HTTP {status}\\n")
    sys.exit(1)
html = (getattr(page, "html_content", None) or str(page))[:5_000_000]
soup = BeautifulSoup(html, "lxml")
for tag in soup(["script", "style", "noscript", "svg", "iframe"]):
    tag.decompose()
text = md(str(soup), heading_style="ATX").strip()
sys.stdout.write(text)
"""


def fetch_with_scrapling(url: str, *, timeout_s: float = 20.0) -> FetchResult:
    """Fetch and convert a URL to Markdown using Scrapling."""
    proc = run_with_metrics(
        [DEFAULT_SCRAPLING_PYTHON, "-c", _SCRAPLING_SCRIPT, url, str(timeout_s)],
        timeout_s=timeout_s,
    )
    if proc.timed_out or proc.returncode != 0:
        combined = f"{proc.stderr}\n{proc.stdout}".strip()
        blocked_code = detect_blocked_status(combined)
        return FetchResult(
            url=url,
            ok=False,
            engine="scrapling",
            status="blocked" if blocked_code else "error",
            http_status=blocked_code,
            error=combined or f"exit {proc.returncode}",
            elapsed_ms=proc.elapsed_ms,
            peak_rss_mb=proc.peak_rss_mb,
            attempts=["scrapling"],
        )

    md_text = proc.stdout.strip()
    return FetchResult(
        url=url,
        ok=bool(md_text),
        engine="scrapling",
        status="ok" if md_text else "error",
        markdown=md_text,
        error="" if md_text else "empty markdown output",
        elapsed_ms=proc.elapsed_ms,
        peak_rss_mb=proc.peak_rss_mb,
        attempts=["scrapling"],
    )
