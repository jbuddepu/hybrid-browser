"""CLI entrypoint for Hybrid Browser."""

from __future__ import annotations

import argparse
import json
import sys

from hybrid_browser.router import smart_fetch
from hybrid_browser.safety import UnsafeURLError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hybrid-browser",
        description="Smart routing browser combining Blood Browser, Scrapling, and Chrome.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    fetch_p = sub.add_parser("fetch", help="Fetch a URL as clean Markdown")
    fetch_p.add_argument("url", help="Public http(s) URL to fetch")
    fetch_p.add_argument("--json", action="store_true", help="Output JSON metadata + markdown")

    args = parser.parse_args(argv)

    if args.command == "fetch":
        try:
            res = smart_fetch(args.url)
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
