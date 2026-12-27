"""Obscura (Rust headless browser) engine adapter."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from hybrid_browser.engines._proc import detect_blocked_status, run_with_metrics
from hybrid_browser.models import FetchResult

DEFAULT_OBSCURA_BIN = os.environ.get(
    "OBSCURA_BIN",
    shutil.which("obscura") or str(Path.home() / ".local/bin/obscura"),
)


def fetch_with_obscura(url: str, *, timeout_s: float = 15.0) -> FetchResult:
    """Fetch clean Markdown from a URL using Obscura CLI."""
    proc = run_with_metrics(
        [DEFAULT_OBSCURA_BIN, "fetch", url, "--dump", "markdown"],
        timeout_s=timeout_s,
    )
    if proc.timed_out or proc.returncode != 0:
        combined = f"{proc.stderr}\n{proc.stdout}".strip()
        blocked_code = detect_blocked_status(combined)
        return FetchResult(
            url=url,
            ok=False,
            engine="obscura",
            status="blocked" if blocked_code else "error",
            http_status=blocked_code,
            error=combined or f"exit {proc.returncode}",
            elapsed_ms=proc.elapsed_ms,
            peak_rss_mb=proc.peak_rss_mb,
            attempts=["obscura"],
        )

    md = proc.stdout.strip()
    return FetchResult(
        url=url,
        ok=bool(md),
        engine="obscura",
        status="ok" if md else "error",
        markdown=md,
        error="" if md else "empty markdown output",
        elapsed_ms=proc.elapsed_ms,
        peak_rss_mb=proc.peak_rss_mb,
        attempts=["obscura"],
    )
