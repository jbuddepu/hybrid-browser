"""MCP server for Hybrid Browser (reading + interactive form actions)."""

from __future__ import annotations

import json
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer
except ImportError:  # mcp < 2.0
    from mcp.server.fastmcp import FastMCP as MCPServer

from hybrid_browser.engines import scrapling_engine as _scrapling_warm  # noqa: F401
from hybrid_browser.interactive import InteractiveSession
from hybrid_browser.router import smart_fetch
from hybrid_browser.safety import wrap_untrusted_content

mcp = MCPServer("hybrid-browser")
_session: InteractiveSession | None = None


def _get_session() -> InteractiveSession:
    global _session
    if _session is None:
        _session = InteractiveSession()
    return _session


@mcp.tool()
def smart_markdown(url: str) -> str:
    """Fetch a public URL using Blood Browser -> Scrapling -> Chrome fallback and return untrusted-framed Markdown."""
    res = smart_fetch(url)
    header = (
        f"[engine={res.engine} attempts={','.join(res.attempts)} "
        f"elapsed_ms={res.elapsed_ms:.1f} bytes={res.markdown_bytes} "
        f"est_tokens={res.estimated_tokens} ok={res.ok}]"
    )
    if not res.ok:
        return f"{header}\nError: {res.error}"
    return f"{header}\n{wrap_untrusted_content(res.markdown, source_url=res.url)}"


@mcp.tool()
def browser_goto(url: str) -> str:
    """Navigate the interactive CDP session to a public URL."""
    info = _get_session().goto(url)
    return json.dumps(info)


@mcp.tool()
def browser_forms() -> str:
    """List form inputs, selects, and buttons on the current interactive page."""
    items: list[dict[str, Any]] = _get_session().list_forms()
    return json.dumps(items, indent=2)


@mcp.tool()
def browser_fill(selector: str, value: str) -> str:
    """Fill a form field matching a CSS selector in the interactive session."""
    return _get_session().fill(selector, value)


@mcp.tool()
def browser_click(selector: str) -> str:
    """Click an element matching a CSS selector in the interactive session."""
    return _get_session().click(selector)


@mcp.tool()
def browser_screenshot(output_path: str) -> str:
    """Save a full-page screenshot of the current interactive page."""
    return _get_session().screenshot(output_path)


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
