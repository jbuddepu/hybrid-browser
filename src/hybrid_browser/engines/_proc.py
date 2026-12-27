"""Subprocess runner with macOS peak RSS measurement and HTTP block detection."""

from __future__ import annotations

import re
import subprocess
import sys
import time
from dataclasses import dataclass

_RSS_RE = re.compile(r"(\d+)\s+maximum resident set size")
_BLOCK_STATUS_RE = re.compile(r"(?:\bHTTP\s*|\bstatus[=:\s]+|\()(401|403|429)\b", re.IGNORECASE)


@dataclass
class ProcOutput:
    returncode: int
    stdout: str
    stderr: str
    elapsed_ms: float
    peak_rss_mb: float
    timed_out: bool = False


def detect_blocked_status(text: str) -> int | None:
    """Return 401, 403, or 429 if present in engine output/error text."""
    m = _BLOCK_STATUS_RE.search(text or "")
    return int(m.group(1)) if m else None


def detect_blocked_page(text: str) -> int | None:
    """Detect 401/403/429 block pages when a browser exits 0 with a block shell."""
    code = detect_blocked_status(text)
    if code:
        return code
    if not text or len(text) > 4000:
        return None
    lower = text.lower()
    if (
        "403 forbidden" in lower
        or "error 403" in lower
        or "access denied" in lower
        or "performing security verification" in lower
        or "verifies you are not a bot" in lower
    ):
        return 403
    if "429 too many requests" in lower or "unusual traffic from your computer network" in lower:
        return 429
    if "401 unauthorized" in lower:
        return 401
    return None


def run_with_metrics(
    cmd: list[str],
    *,
    timeout_s: float,
    stdin_text: str | None = None,
) -> ProcOutput:
    """Run a command and measure elapsed_ms and peak RSS (via /usr/bin/time -l on macOS)."""
    wrapped = ["/usr/bin/time", "-l", *cmd] if sys.platform == "darwin" else cmd
    start = time.perf_counter()
    try:
        proc = subprocess.run(
            wrapped,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        stderr = proc.stderr or ""
        peak_rss_mb = 0.0
        if sys.platform == "darwin":
            m = _RSS_RE.search(stderr)
            if m:
                peak_rss_mb = round(int(m.group(1)) / (1024.0 * 1024.0), 2)
        return ProcOutput(
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=stderr,
            elapsed_ms=elapsed_ms,
            peak_rss_mb=peak_rss_mb,
        )
    except subprocess.TimeoutExpired:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ProcOutput(
            returncode=-1,
            stdout="",
            stderr=f"timeout after {timeout_s}s",
            elapsed_ms=elapsed_ms,
            peak_rss_mb=0.0,
            timed_out=True,
        )
    except OSError as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ProcOutput(
            returncode=-1,
            stdout="",
            stderr=str(exc),
            elapsed_ms=elapsed_ms,
            peak_rss_mb=0.0,
        )
