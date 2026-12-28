"""CLI entrypoint for Hybrid Browser."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys

from hybrid_browser.engines.blood import DEFAULT_BLOOD_BIN
from hybrid_browser.engines.chrome_engine import DEFAULT_CHROME_BIN
from hybrid_browser.engines.obscura_engine import DEFAULT_OBSCURA_BIN
from hybrid_browser.engines.scrapling_engine import DEFAULT_SCRAPLING_PYTHON
from hybrid_browser.router import smart_fetch
from hybrid_browser.safety import UnsafeURLError


def _check_bin(path_or_cmd: str) -> bool:
    return os.path.exists(path_or_cmd) or shutil.which(path_or_cmd) is not None


def doctor_report() -> dict[str, dict[str, object]]:
    """Check availability of configured browser and scraping engines."""
    return {
        "scrapling": {"path": DEFAULT_SCRAPLING_PYTHON, "available": _check_bin(DEFAULT_SCRAPLING_PYTHON)},
        "blood-browser": {"path": DEFAULT_BLOOD_BIN, "available": _check_bin(DEFAULT_BLOOD_BIN)},
        "chrome": {"path": DEFAULT_CHROME_BIN, "available": _check_bin(DEFAULT_CHROME_BIN)},
        "obscura (optional)": {"path": DEFAULT_OBSCURA_BIN, "available": _check_bin(DEFAULT_OBSCURA_BIN)},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hybrid-browser",
        description="Smart routing browser combining Scrapling, Blood Browser, and Chrome.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    fetch_p = sub.add_parser("fetch", help="Fetch a URL as clean Markdown")
    fetch_p.add_argument("url", help="Public http(s) URL to fetch")
    fetch_p.add_argument("--timeout", type=float, default=None, help="Per-engine timeout in seconds")
    fetch_p.add_argument("--json", action="store_true", help="Output JSON metadata + markdown")

    sub.add_parser("doctor", help="Check availability of installed engines")

    args = parser.parse_args(argv)

    if args.command == "doctor":
        report = doctor_report()
        print(json.dumps(report, indent=2))
        required_ok = all(report[k]["available"] for k in ("scrapling", "blood-browser"))
        return 0 if required_ok else 1

    if args.command == "fetch":
        try:
            res = smart_fetch(args.url, timeout_s=args.timeout)
        except UnsafeURLError as exc:
            print(f"Blocked unsafe URL: {exc}", file=sys.stderr)
            return 2

        if args.json:
            print(
                json.dumps(
                    {
                        "url": res.url,
                        "ok": res.ok,
                        "engine": res.engine,
                        "status": res.status,
                        "attempts": res.attempts,
                        "elapsed_ms": round(res.elapsed_ms, 2),
                        "markdown_bytes": res.markdown_bytes,
                        "estimated_tokens": res.estimated_tokens,
                        "error": res.error,
                        "markdown": res.markdown,
                    },
                    indent=2,
                )
            )
        else:
            if not res.ok:
                print(f"Failed ({res.attempts}): {res.error}", file=sys.stderr)
                return 1
            print(res.markdown)
        return 0 if res.ok else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
