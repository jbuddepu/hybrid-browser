"""Benchmark Blood Browser, Obscura, Scrapling, Chrome, and Hybrid Router across 100 sites x 3 runs."""

from __future__ import annotations

import argparse
import json
import math
import statistics
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from hybrid_browser.domain_cache import DEFAULT_CACHE_PATH
from hybrid_browser.engines.blood import fetch_with_blood
from hybrid_browser.engines.chrome_engine import fetch_with_chrome
from hybrid_browser.engines.obscura_engine import fetch_with_obscura
from hybrid_browser.engines.scrapling_engine import fetch_with_scrapling
from hybrid_browser.models import FetchResult
from hybrid_browser.router import is_usable_result, smart_fetch
from hybrid_browser.safety import is_allowed_by_robots


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[idx]


def _clear_domain_cache() -> None:
    if DEFAULT_CACHE_PATH.exists():
        DEFAULT_CACHE_PATH.unlink()


def _load_sites(path: Path, limit: int) -> list[tuple[str, str]]:
    sites: list[tuple[str, str]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "|" in line:
            url, expected = line.split("|", 1)
            sites.append((url.strip(), expected.strip()))
        else:
            sites.append((line, ""))
    return sites[:limit]


def _run_one(mode_name: str, url: str, expected_text: str) -> dict:
    try:
        if mode_name != "hybrid_router" and not is_allowed_by_robots(url):
            return {
                "url": url,
                "status": "blocked",
                "engine": "robots",
                "elapsed_ms": 0.0,
                "peak_rss_mb": 0.0,
                "markdown_bytes": 0,
                "reason": "disallowed by robots.txt",
                "attempts_detail": [
                    {"engine": "robots", "elapsed_ms": 0.0, "http_status": None, "status": "blocked", "rejection_reason": "disallowed by robots.txt"}
                ],
            }

        if mode_name == "blood_only":
            res: FetchResult = fetch_with_blood(url, timeout_s=10.0)
        elif mode_name == "obscura_only":
            res = fetch_with_obscura(url, timeout_s=15.0)
        elif mode_name == "scrapling_only":
            res = fetch_with_scrapling(url, timeout_s=12.0)
        elif mode_name == "chrome_only":
            res = fetch_with_chrome(url, timeout_s=20.0)
        elif mode_name == "hybrid_scrapling_first":
            res = smart_fetch(
                url,
                respect_robots=True,
                engines=(
                    lambda u: fetch_with_scrapling(u, timeout_s=12.0),
                    lambda u: fetch_with_blood(u, timeout_s=10.0),
                    lambda u: fetch_with_chrome(u, timeout_s=20.0),
                ),
            )
        else:
            res = smart_fetch(
                url,
                respect_robots=True,
                engines=(
                    lambda u: fetch_with_scrapling(u, timeout_s=12.0),
                    lambda u: fetch_with_blood(u, timeout_s=10.0),
                    lambda u: fetch_with_chrome(u, timeout_s=20.0),
                ),
            )

        attempts_detail = res.attempts_detail or [
            {
                "engine": res.engine,
                "elapsed_ms": round(res.elapsed_ms, 1),
                "http_status": res.http_status,
                "status": res.status,
                "rejection_reason": "" if res.ok else (res.error or "unusable/short output"),
            }
        ]

        if res.status == "blocked":
            return {
                "url": url,
                "status": "blocked",
                "engine": res.engine,
                "elapsed_ms": res.elapsed_ms,
                "peak_rss_mb": res.peak_rss_mb,
                "markdown_bytes": 0,
                "reason": res.error or f"HTTP {res.http_status}",
                "attempts_detail": attempts_detail,
            }

        usable = is_usable_result(res)
        has_expected = (not expected_text) or (expected_text.lower() in res.markdown.lower())

        if usable and has_expected:
            return {
                "url": url,
                "status": "ok",
                "engine": res.engine,
                "elapsed_ms": res.elapsed_ms,
                "peak_rss_mb": res.peak_rss_mb,
                "markdown_bytes": res.markdown_bytes,
                "reason": "",
                "attempts_detail": attempts_detail,
            }

        reason = res.error or (f"missing expected text {expected_text!r}" if usable else "unusable/short output")
        return {
            "url": url,
            "status": "error",
            "engine": res.engine,
            "elapsed_ms": res.elapsed_ms,
            "peak_rss_mb": res.peak_rss_mb,
            "markdown_bytes": 0,
            "reason": reason,
            "attempts_detail": attempts_detail,
        }
    except Exception as exc:
        return {
            "url": url,
            "status": "error",
            "engine": mode_name,
            "elapsed_ms": 0.0,
            "peak_rss_mb": 0.0,
            "markdown_bytes": 0,
            "reason": str(exc),
            "attempts_detail": [
                {"engine": mode_name, "elapsed_ms": 0.0, "http_status": None, "status": "error", "rejection_reason": str(exc)}
            ],
        }


_LOG_LOCK = threading.Lock()


def run_benchmark(
    sites: list[tuple[str, str]],
    *,
    repeats: int = 3,
    workers: int = 6,
    log_jsonl: Path | None = None,
    modes: tuple[str, ...] = ("blood_only", "obscura_only", "scrapling_only", "chrome_only", "hybrid_router"),
) -> dict:
    if log_jsonl is not None:
        log_jsonl.parent.mkdir(parents=True, exist_ok=True)
        log_jsonl.write_text("", encoding="utf-8")

    summary: dict[str, dict] = {}

    for name in modes:
        all_results: list[dict] = []
        for run_idx in range(1, repeats + 1):
            _clear_domain_cache()
            print(
                f"\n=== [{name}] Run {run_idx}/{repeats} ({len(sites)} sites, workers={workers}) ===",
                flush=True,
            )
            run_results: list[dict] = []
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {pool.submit(_run_one, name, u, exp): u for u, exp in sites}
                for idx, fut in enumerate(as_completed(futures), 1):
                    item = fut.result()
                    item["mode"] = name
                    item["run"] = run_idx
                    run_results.append(item)
                    if log_jsonl is not None:
                        with _LOG_LOCK:
                            with log_jsonl.open("a", encoding="utf-8") as fh:
                                fh.write(json.dumps(item) + "\n")
                    if idx % 20 == 0 or idx == len(sites):
                        ok_n = sum(1 for r in run_results if r["status"] == "ok")
                        blk_n = sum(1 for r in run_results if r["status"] == "blocked")
                        print(
                            f"[{name} r{run_idx}] {idx}/{len(sites)} (ok={ok_n}, blocked={blk_n})",
                            flush=True,
                        )
            all_results.extend(run_results)

        total = len(all_results)
        ok_items = [r for r in all_results if r["status"] == "ok"]
        blocked_items = [r for r in all_results if r["status"] == "blocked"]
        failed_items = [r for r in all_results if r["status"] == "error"]

        times_ms = [r["elapsed_ms"] for r in all_results if r["elapsed_ms"] > 0]
        rss_vals = [r["peak_rss_mb"] for r in all_results if r["peak_rss_mb"] > 0]
        sizes = [r["markdown_bytes"] for r in ok_items]

        summary[name] = {
            "total_evaluations": total,
            "repeats": repeats,
            "successes": len(ok_items),
            "blocked": len(blocked_items),
            "failed": len(failed_items),
            "success_rate_pct": round((len(ok_items) / total) * 100, 2) if total else 0.0,
            "blocked_rate_pct": round((len(blocked_items) / total) * 100, 2) if total else 0.0,
            "median_ms": round(statistics.median(times_ms), 1) if times_ms else 0.0,
            "p95_ms": round(_p95(times_ms), 1) if times_ms else 0.0,
            "median_peak_rss_mb": round(statistics.median(rss_vals), 2) if rss_vals else 0.0,
            "max_peak_rss_mb": round(max(rss_vals), 2) if rss_vals else 0.0,
            "median_markdown_bytes": int(statistics.median(sizes)) if sizes else 0,
            "blocked_sample": [{"url": r["url"], "run": r["run"], "reason": r["reason"]} for r in blocked_items[:15]],
            "failures_sample": [{"url": r["url"], "run": r["run"], "reason": r["reason"]} for r in failed_items[:15]],
        }
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run 100-site x 3 Hybrid Browser benchmark")
    parser.add_argument(
        "--sites",
        default=str(Path(__file__).with_name("sites_100.txt")),
        help="Path to 'URL | expected_text' file",
    )
    parser.add_argument("--limit", type=int, default=100, help="Limit number of sites")
    parser.add_argument("--repeats", type=int, default=3, help="Number of full runs")
    parser.add_argument("--workers", type=int, default=6, help="Concurrent workers")
    parser.add_argument("--modes", default="blood_only,obscura_only,scrapling_only,chrome_only,hybrid_router", help="Comma-separated modes")
    parser.add_argument("--log-jsonl", default="benchmark_attempts.jsonl", help="JSONL path for per-attempt logs")
    parser.add_argument("--out", default="benchmark_results.json", help="Output JSON file")
    args = parser.parse_args()

    sites = _load_sites(Path(args.sites), args.limit)
    modes = tuple(m.strip() for m in args.modes.split(",") if m.strip())
    report = run_benchmark(
        sites,
        repeats=args.repeats,
        workers=args.workers,
        log_jsonl=Path(args.log_jsonl) if args.log_jsonl else None,
        modes=modes,
    )
    Path(args.out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("\n=== Summary ===", flush=True)
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
