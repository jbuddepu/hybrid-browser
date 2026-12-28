"""Scrapling engine adapter (in-process when available, subprocess fallback)."""

from __future__ import annotations

import os
import resource
import sys
import time
from pathlib import Path
from urllib.parse import urljoin

from hybrid_browser.engines._proc import detect_blocked_status, run_with_metrics
from hybrid_browser.models import FetchResult
from hybrid_browser.safety import UnsafeURLError, is_allowed_by_robots, validate_public_url

_LOCAL_SCRAPLING_PY = Path.home() / ".local/share/scrapling-env/bin/python"
DEFAULT_SCRAPLING_PYTHON = os.environ.get(
    "SCRAPLING_PYTHON",
    str(_LOCAL_SCRAPLING_PY) if _LOCAL_SCRAPLING_PY.exists() else sys.executable,
)

try:
    from bs4 import BeautifulSoup as _BeautifulSoup
    from markdownify import markdownify as _md
    from scrapling.fetchers import Fetcher as _Fetcher

    _IN_PROCESS_AVAILABLE = True
except ImportError:
    _BeautifulSoup = None
    _md = None
    _Fetcher = None
    _IN_PROCESS_AVAILABLE = False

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


def _self_rss_mb() -> float:
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    divisor = (1024.0 * 1024.0) if sys.platform == "darwin" else 1024.0
    return round(rss / divisor, 2)


def _fetch_in_process(
    url: str,
    *,
    timeout_s: float,
    allow_private: bool,
    respect_robots: bool,
) -> FetchResult:
    assert _Fetcher is not None and _BeautifulSoup is not None and _md is not None
    start = time.perf_counter()
    current_url = url
    page = None
    status = 200

    try:
        for _hop in range(6):
            validate_public_url(current_url, allow_private=allow_private)
            if respect_robots and not is_allowed_by_robots(current_url):
                return FetchResult(
                    url=url,
                    ok=False,
                    engine="scrapling",
                    status="blocked",
                    error="disallowed by robots.txt",
                    elapsed_ms=(time.perf_counter() - start) * 1000.0,
                    peak_rss_mb=_self_rss_mb(),
                    attempts=["scrapling"],
                )

            page = _Fetcher.get(current_url, timeout=timeout_s, follow_redirects=False, cookies={})
            status = int(getattr(page, "status", 200) or 200)

            if status in (401, 403, 429):
                return FetchResult(
                    url=url,
                    ok=False,
                    engine="scrapling",
                    status="blocked",
                    http_status=status,
                    error=f"HTTP {status}",
                    elapsed_ms=(time.perf_counter() - start) * 1000.0,
                    peak_rss_mb=_self_rss_mb(),
                    attempts=["scrapling"],
                )

            if status in (301, 302, 303, 307, 308):
                headers = getattr(page, "headers", {}) or {}
                loc = headers.get("location") or headers.get("Location")
                if not loc:
                    break
                current_url = urljoin(current_url, str(loc))
                continue

            if status >= 400:
                return FetchResult(
                    url=url,
                    ok=False,
                    engine="scrapling",
                    status="error",
                    http_status=status,
                    error=f"HTTP {status}",
                    elapsed_ms=(time.perf_counter() - start) * 1000.0,
                    peak_rss_mb=_self_rss_mb(),
                    attempts=["scrapling"],
                )
            break
        else:
            return FetchResult(
                url=url,
                ok=False,
                engine="scrapling",
                status="error",
                error="too many redirects",
                elapsed_ms=(time.perf_counter() - start) * 1000.0,
                peak_rss_mb=_self_rss_mb(),
                attempts=["scrapling"],
            )

        html = (getattr(page, "html_content", None) or str(page))[:5_000_000]
        soup = _BeautifulSoup(html, "lxml")
        for tag in soup(["script", "style", "noscript", "svg", "iframe"]):
            tag.decompose()
        md_text = _md(str(soup), heading_style="ATX").strip()
        return FetchResult(
            url=url,
            ok=bool(md_text),
            engine="scrapling",
            status="ok" if md_text else "error",
            http_status=status,
            markdown=md_text,
            error="" if md_text else "empty markdown output",
            elapsed_ms=(time.perf_counter() - start) * 1000.0,
            peak_rss_mb=_self_rss_mb(),
            attempts=["scrapling"],
        )
    except UnsafeURLError as exc:
        return FetchResult(
            url=url,
            ok=False,
            engine="scrapling",
            status="blocked",
            error=str(exc),
            elapsed_ms=(time.perf_counter() - start) * 1000.0,
            peak_rss_mb=_self_rss_mb(),
            attempts=["scrapling"],
        )
    except Exception as exc:
        return FetchResult(
            url=url,
            ok=False,
            engine="scrapling",
            status="error",
            error=str(exc),
            elapsed_ms=(time.perf_counter() - start) * 1000.0,
            peak_rss_mb=_self_rss_mb(),
            attempts=["scrapling"],
        )


def fetch_with_scrapling(
    url: str,
    *,
    timeout_s: float = 20.0,
    allow_private: bool = False,
    respect_robots: bool = True,
) -> FetchResult:
    """Fetch and convert a URL to Markdown using Scrapling."""
    if _IN_PROCESS_AVAILABLE:
        return _fetch_in_process(
            url,
            timeout_s=timeout_s,
            allow_private=allow_private,
            respect_robots=respect_robots,
        )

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
