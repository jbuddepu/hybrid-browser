"""Scrapling engine adapter (in-process when available, subprocess fallback)."""

from __future__ import annotations

import os
import resource
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urljoin

from hybrid_browser.engines._proc import detect_blocked_status, is_challenge_page, run_with_metrics
from hybrid_browser.models import FetchResult
from hybrid_browser.safety import (
    UnsafeURLError,
    is_allowed_by_robots,
    resolve_public_url,
    validate_public_url,
)

_LOCAL_SCRAPLING_PY = Path.home() / ".local/share/scrapling-env/bin/python"
DEFAULT_SCRAPLING_PYTHON = os.environ.get(
    "SCRAPLING_PYTHON",
    str(_LOCAL_SCRAPLING_PY) if _LOCAL_SCRAPLING_PY.exists() else sys.executable,
)

_BeautifulSoup = None
_md = None
_FetcherSession = None
_IN_PROCESS_AVAILABLE: bool | None = None


def _ensure_in_process() -> bool:
    """Lazily import Scrapling and HTML-to-Markdown libraries only when needed."""
    global _BeautifulSoup, _md, _FetcherSession, _IN_PROCESS_AVAILABLE
    if _IN_PROCESS_AVAILABLE is not None:
        return _IN_PROCESS_AVAILABLE
    try:
        from bs4 import BeautifulSoup
        from markdownify import markdownify
        from scrapling.fetchers import FetcherSession

        _BeautifulSoup = BeautifulSoup
        _md = markdownify
        _FetcherSession = FetcherSession
        _IN_PROCESS_AVAILABLE = True
    except ImportError:
        _IN_PROCESS_AVAILABLE = False
    return _IN_PROCESS_AVAILABLE

_THREAD_LOCAL = threading.local()


def _get_session():
    """Return a thread-local FetcherSession client for connection reuse."""
    client = getattr(_THREAD_LOCAL, "client", None)
    if client is None:
        assert _FetcherSession is not None
        sess = _FetcherSession()
        client = sess.__enter__()
        _THREAD_LOCAL.session = sess
        _THREAD_LOCAL.client = client
    return client


def _clear_session_cookies(client: object) -> None:
    """Clear any cookies from the reused HTTP client so requests stay isolated."""
    curl_sess = getattr(client, "_curl_session", None)
    cookies = getattr(curl_sess, "cookies", None)
    if cookies is not None:
        cookies.clear()
    curl = getattr(curl_sess, "curl", None)
    if curl is not None:
        try:
            from curl_cffi import CurlOpt

            curl.setopt(CurlOpt.COOKIELIST, "ALL")
        except Exception:
            pass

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


@contextmanager
def _pinned_ip(client: object, pin: tuple[str, int, str] | None):
    """Pin host:port to the validated IP in libcurl for this request only."""
    if pin is None:
        yield
        return
    curl = getattr(getattr(client, "_curl_session", None), "curl", None)
    if curl is None:
        yield
        return
    host, port, ip = pin
    try:
        from curl_cffi import CurlOpt

        curl.setopt(CurlOpt.RESOLVE, [f"{host}:{port}:{ip}"])
    except Exception:
        yield
        return
    try:
        yield
    finally:
        try:
            curl.setopt(CurlOpt.RESOLVE, [f"-{host}:{port}"])
        except Exception:
            pass


def _fetch_in_process(
    url: str,
    *,
    timeout_s: float,
    allow_private: bool,
    respect_robots: bool,
) -> FetchResult:
    assert _FetcherSession is not None and _BeautifulSoup is not None and _md is not None
    start = time.perf_counter()
    deadline = start + timeout_s
    current_url = url
    page = None
    status = 200
    sess = _get_session()
    _clear_session_cookies(sess)

    try:
        for _hop in range(6):
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                return FetchResult(
                    url=url,
                    ok=False,
                    engine="scrapling",
                    status="error",
                    error=f"timeout after {timeout_s}s",
                    elapsed_ms=(time.perf_counter() - start) * 1000.0,
                    peak_rss_mb=_self_rss_mb(),
                    attempts=["scrapling"],
                )

            _, pin = resolve_public_url(current_url, allow_private=allow_private)
            if respect_robots and not is_allowed_by_robots(current_url, allow_private=allow_private):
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

            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                return FetchResult(
                    url=url,
                    ok=False,
                    engine="scrapling",
                    status="error",
                    error=f"timeout after {timeout_s}s",
                    elapsed_ms=(time.perf_counter() - start) * 1000.0,
                    peak_rss_mb=_self_rss_mb(),
                    attempts=["scrapling"],
                )

            with _pinned_ip(sess, pin):
                page = sess.get(
                    current_url,
                    timeout=remaining,
                    retries=1,
                    retry_delay=0,
                    follow_redirects=False,
                    cookies={},
                )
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

        resp_headers = getattr(page, "headers", {}) or {}
        content_type = ""
        for k, v in resp_headers.items():
            if str(k).lower() == "content-type":
                content_type = str(v).lower()
                break

        raw_body = getattr(page, "body", b"") or b""
        html = (getattr(page, "html_content", None) or str(page))[:5_000_000]
        if "application/pdf" in content_type or raw_body[:5] == b"%PDF-" or html.lstrip().startswith("%PDF-"):
            return FetchResult(
                url=url,
                ok=False,
                engine="scrapling",
                status="error",
                http_status=status,
                error="unsupported content-type: application/pdf",
                elapsed_ms=(time.perf_counter() - start) * 1000.0,
                peak_rss_mb=_self_rss_mb(),
                attempts=["scrapling"],
            )

        soup = _BeautifulSoup(html, "lxml")
        for tag in soup(["script", "style", "noscript", "svg", "iframe"]):
            tag.decompose()
        md_text = _md(str(soup), heading_style="ATX").strip()
        if is_challenge_page(md_text, html):
            return FetchResult(
                url=url,
                ok=False,
                engine="scrapling",
                status="blocked",
                http_status=status,
                error="challenge page detected",
                elapsed_ms=(time.perf_counter() - start) * 1000.0,
                peak_rss_mb=_self_rss_mb(),
                attempts=["scrapling"],
            )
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
    finally:
        _clear_session_cookies(sess)


def fetch_with_scrapling(
    url: str,
    *,
    timeout_s: float = 20.0,
    allow_private: bool = False,
    respect_robots: bool = True,
) -> FetchResult:
    """Fetch and convert a URL to Markdown using Scrapling."""
    if _ensure_in_process():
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
