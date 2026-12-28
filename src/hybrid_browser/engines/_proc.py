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


_STRONG_CHALLENGE_HTML_MARKERS = (
    "attention required! | cloudflare",
    'id="challenge-form"',
    "id='challenge-form'",
    'id="cf-please-wait"',
    "id='cf-please-wait'",
)

_WIDGET_HTML_MARKERS = (
    "cf-turnstile",
    "cdn-cgi/challenge-platform",
    "cf-chl",
    "g-recaptcha",
    "h-captcha",
    "px-captcha",
    "datadome",
)

_CHALLENGE_TEXT_MARKERS = (
    "just a moment...",
    "verify you are human",
    "verifies you are not a bot",
    "performing security verification",
    "checking if the site connection is secure",
    "checking your browser before accessing",
    "enable javascript and cookies to continue",
    "unusual traffic from your computer network",
)


def is_challenge_page(text: str, html: str = "") -> bool:
    """Return True if an HTTP 200 response looks like an anti-bot challenge page."""
    stripped_len = len(text.strip()) if text else 0
    if html and stripped_len <= 8000:
        html_lower = html.lower()
        if any(marker in html_lower for marker in _STRONG_CHALLENGE_HTML_MARKERS):
            return True
        if stripped_len < 300 and any(marker in html_lower for marker in _WIDGET_HTML_MARKERS):
            return True
    if text and stripped_len <= 4000:
        text_lower = text.lower()
        if any(marker in text_lower for marker in _CHALLENGE_TEXT_MARKERS):
            return True
    return False


def detect_blocked_page(text: str) -> int | None:
    """Detect 401/403/429 block pages when a browser exits 0 with a block shell."""
    if not text or len(text) > 4000:
        return None
    stripped = text.strip()
    if len(stripped) <= 300:
        code = detect_blocked_status(stripped)
        if code:
            return code
    if len(stripped) > 1500:
        return None
    lower = stripped.lower()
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
