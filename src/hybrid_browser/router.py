"""Smart router: Scrapling -> Blood Browser -> Chrome (Obscura optional) with robots.txt and block-stop."""

from __future__ import annotations

import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from functools import partial
from typing import Callable

from hybrid_browser.domain_cache import get_preferred_engine, record_winning_engine
from hybrid_browser.engines._proc import is_challenge_page
from hybrid_browser.engines.chrome_engine import fetch_with_chrome
from hybrid_browser.engines.scrapling_engine import fetch_with_scrapling
from hybrid_browser.models import FetchResult
from hybrid_browser.safety import (
    SiteRateLimitError,
    check_site_rate_limit,
    is_allowed_by_robots,
    validate_public_url,
)

_JS_SHELL_MARKERS = (
    "you need to enable javascript",
    "please enable javascript",
    "javascript is required",
    "enable cookies",
    "just a moment...",
    "checking your browser",
    "access denied",
)

_DEFAULT_ENGINES: list[tuple[str, Callable[[str], FetchResult]]] = [
    ("scrapling", fetch_with_scrapling),
    ("chrome", fetch_with_chrome),
]


def is_usable_result(result: FetchResult, *, min_chars: int = 80) -> bool:
    """Return True if a FetchResult contains meaningful, non-shell content."""
    if not result.ok or result.status == "blocked":
        return False
    text = result.markdown.strip()
    if len(text) < min_chars:
        return False
    lower = text.lower()
    if len(text) < 500 and any(marker in lower for marker in _JS_SHELL_MARKERS):
        return False
    if is_challenge_page(text, result.html):
        return False
    return True


def _ordered_pipeline(
    url: str,
    *,
    use_cache: bool,
    engines: tuple[Callable[[str], FetchResult], ...] | None,
) -> list[tuple[str, Callable[[str], FetchResult]]]:
    if engines is not None:
        named: list[tuple[str, Callable[[str], FetchResult]]] = []
        for i, fn in enumerate(engines):
            base = getattr(fn, "func", fn)
            named.append((getattr(base, "__name__", f"engine_{i}"), fn))
        return named

    pipeline = list(_DEFAULT_ENGINES)
    if use_cache:
        preferred = get_preferred_engine(url)
        if preferred:
            pipeline.sort(key=lambda pair: 0 if pair[0] == preferred else 1)
    return pipeline


def smart_fetch(
    url: str,
    *,
    allow_private: bool = False,
    respect_robots: bool = True,
    use_cache: bool = True,
    hedge_delay_s: float = 2.5,
    timeout_s: float | None = None,
    max_requests_per_host: int = 30,
    rate_window_s: float = 60.0,
    engines: tuple[Callable[[str], FetchResult], ...] | None = None,
) -> FetchResult:
    """Fetch a URL by routing across Blood Browser, Scrapling, and Chrome.

    Respects robots.txt and stops immediately on HTTP 401/403/429 ("blocked").
    """
    safe_url = validate_public_url(url, allow_private=allow_private)

    try:
        check_site_rate_limit(safe_url, max_requests=max_requests_per_host, window_s=rate_window_s)
    except SiteRateLimitError as exc:
        retry_after = round(exc.retry_after_s, 2)
        return FetchResult(
            url=safe_url,
            ok=False,
            engine="rate_limit",
            status="rate_limited",
            retry_after_s=retry_after,
            error=f"{exc}; retry after {retry_after:.1f}s",
        )

    start = time.perf_counter()
    deadline = (start + timeout_s) if timeout_s is not None else None
    attempts: list[str] = []
    attempts_detail: list[dict] = []
    last_result: FetchResult | None = None
    peak_rss_mb = 0.0

    def _remaining() -> float | None:
        return None if deadline is None else max(0.0, deadline - time.perf_counter())

    def _timeout_result() -> FetchResult:
        return FetchResult(
            url=safe_url,
            ok=False,
            engine="router",
            status="error",
            error=f"overall timeout after {timeout_s}s",
            elapsed_ms=(time.perf_counter() - start) * 1000.0,
            peak_rss_mb=peak_rss_mb,
            attempts=attempts,
            attempts_detail=attempts_detail,
        )

    if respect_robots:
        rem = _remaining()
        if rem is not None and rem <= 0:
            return _timeout_result()
        if rem is not None:
            allowed = is_allowed_by_robots(safe_url, timeout_s=min(4.0, rem))
        else:
            allowed = is_allowed_by_robots(safe_url)
        rem_after = _remaining()
        if rem_after is not None and rem_after <= 0:
            return _timeout_result()
        if not allowed:
            return FetchResult(
                url=safe_url,
                ok=False,
                engine="robots",
                status="blocked",
                error="disallowed by robots.txt",
            )

    effective_engines = engines
    if effective_engines is None and timeout_s is not None:
        effective_engines = (
            partial(fetch_with_scrapling, timeout_s=timeout_s),
            partial(fetch_with_chrome, timeout_s=timeout_s),
        )
    pipeline = _ordered_pipeline(safe_url, use_cache=use_cache, engines=effective_engines)
    if not pipeline:
        return FetchResult(url=safe_url, ok=False, engine="none", status="error", error="no engines configured")

    def _record(res: FetchResult, name: str) -> None:
        attempts_detail.append(
            {
                "engine": res.engine or name,
                "elapsed_ms": round(res.elapsed_ms, 1),
                "http_status": res.http_status,
                "status": res.status,
                "rejection_reason": "" if is_usable_result(res) else (res.error or "unusable/short output"),
            }
        )

    # Hedged race between primary and secondary engine when >= 2 engines exist
    if len(pipeline) >= 2 and hedge_delay_s > 0:
        (name0, fn0), (name1, fn1) = pipeline[0], pipeline[1]
        pool = ThreadPoolExecutor(max_workers=2)
        try:
            f0 = pool.submit(fn0, safe_url)
            attempts.append(name0)
            rem = _remaining()
            if rem is not None and rem <= 0:
                return _timeout_result()
            wait_s = min(hedge_delay_s, rem) if rem is not None else hedge_delay_s
            done, _ = wait({f0}, timeout=wait_s)
            if f0 in done:
                res0 = f0.result()
                _record(res0, name0)
                last_result = res0
                peak_rss_mb = max(peak_rss_mb, res0.peak_rss_mb)
                if res0.status == "blocked" or res0.error.startswith("unsupported content-type:"):
                    res0.attempts = attempts
                    res0.attempts_detail = attempts_detail
                    res0.elapsed_ms = (time.perf_counter() - start) * 1000.0
                    res0.peak_rss_mb = peak_rss_mb
                    return res0
                if is_usable_result(res0):
                    res0.attempts = attempts
                    res0.attempts_detail = attempts_detail
                    res0.elapsed_ms = (time.perf_counter() - start) * 1000.0
                    res0.peak_rss_mb = peak_rss_mb
                    if use_cache and engines is None:
                        record_winning_engine(safe_url, res0.engine)
                    return res0
                remaining = pipeline[1:]
            else:
                f1 = pool.submit(fn1, safe_url)
                attempts.append(name1)
                pending = {f0, f1}
                while pending:
                    rem = _remaining()
                    if rem is not None and rem <= 0:
                        return _timeout_result()
                    finished, pending = wait(pending, timeout=rem, return_when=FIRST_COMPLETED)
                    if not finished:
                        return _timeout_result()
                    for fut in finished:
                        res = fut.result()
                        _record(res, res.engine)
                        last_result = res
                        peak_rss_mb = max(peak_rss_mb, res.peak_rss_mb)
                        if res.status == "blocked":
                            res.attempts = attempts
                            res.attempts_detail = attempts_detail
                            res.elapsed_ms = (time.perf_counter() - start) * 1000.0
                            res.peak_rss_mb = peak_rss_mb
                            return res
                        if is_usable_result(res):
                            res.attempts = attempts
                            res.attempts_detail = attempts_detail
                            res.elapsed_ms = (time.perf_counter() - start) * 1000.0
                            res.peak_rss_mb = peak_rss_mb
                            if use_cache and engines is None:
                                record_winning_engine(safe_url, res.engine)
                            return res
                remaining = pipeline[2:]
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
    else:
        remaining = pipeline

    for name, fetcher in remaining:
        rem = _remaining()
        if rem is not None and rem <= 0:
            return _timeout_result()
        attempts.append(name)
        if rem is not None:
            seq_pool = ThreadPoolExecutor(max_workers=1)
            try:
                fut = seq_pool.submit(fetcher, safe_url)
                done, _ = wait({fut}, timeout=rem)
                if fut not in done:
                    return _timeout_result()
                res = fut.result()
            finally:
                seq_pool.shutdown(wait=False, cancel_futures=True)
        else:
            res = fetcher(safe_url)
        _record(res, name)
        last_result = res
        peak_rss_mb = max(peak_rss_mb, res.peak_rss_mb)
        if res.status == "blocked":
            res.attempts = attempts
            res.attempts_detail = attempts_detail
            res.elapsed_ms = (time.perf_counter() - start) * 1000.0
            res.peak_rss_mb = peak_rss_mb
            return res
        if is_usable_result(res):
            res.attempts = attempts
            res.attempts_detail = attempts_detail
            res.elapsed_ms = (time.perf_counter() - start) * 1000.0
            res.peak_rss_mb = peak_rss_mb
            if use_cache and engines is None:
                record_winning_engine(safe_url, res.engine)
            return res

    assert last_result is not None
    last_result.attempts = attempts
    last_result.attempts_detail = attempts_detail
    last_result.elapsed_ms = (time.perf_counter() - start) * 1000.0
    last_result.peak_rss_mb = peak_rss_mb
    return last_result
