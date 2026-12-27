"""Blood Browser engine adapter."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from hybrid_browser.engines._proc import detect_blocked_page, detect_blocked_status, run_with_metrics
from hybrid_browser.models import FetchResult

DEFAULT_BLOOD_BIN = os.environ.get(
    "BLOOD_BROWSER_BIN",
    shutil.which("blood-browser") or str(Path.home() / ".local/bin/blood-browser"),
)


def fetch_with_blood(url: str, *, timeout_s: float = 15.0) -> FetchResult:
    """Fetch clean Markdown from a URL using Blood Browser CLI."""
    proc = run_with_metrics([DEFAULT_BLOOD_BIN, "markdown", url], timeout_s=timeout_s)
    if proc.timed_out or proc.returncode != 0:
        combined = f"{proc.stderr}\n{proc.stdout}".strip()
        blocked_code = detect_blocked_status(combined)
        return FetchResult(
            url=url,
            ok=False,
            engine="blood-browser",
            status="blocked" if blocked_code else "error",
            http_status=blocked_code,
            error=combined or f"exit {proc.returncode}",
            elapsed_ms=proc.elapsed_ms,
            peak_rss_mb=proc.peak_rss_mb,
            attempts=["blood-browser"],
        )

    md = proc.stdout.strip()
    blocked_code = detect_blocked_page(md)
    if blocked_code:
        return FetchResult(
            url=url,
            ok=False,
            engine="blood-browser",
            status="blocked",
            http_status=blocked_code,
            error=f"HTTP {blocked_code} block page",
            elapsed_ms=proc.elapsed_ms,
            peak_rss_mb=proc.peak_rss_mb,
            attempts=["blood-browser"],
        )
    return FetchResult(
        url=url,
        ok=bool(md),
        engine="blood-browser",
        status="ok" if md else "error",
        markdown=md,
        error="" if md else "empty markdown output",
        elapsed_ms=proc.elapsed_ms,
        peak_rss_mb=proc.peak_rss_mb,
        attempts=["blood-browser"],
    )
