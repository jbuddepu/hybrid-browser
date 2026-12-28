"""SSRF, robots.txt, and prompt-injection safety guardrails."""

from __future__ import annotations

from collections import deque
import ipaddress
import re
import socket
import threading
import time
import urllib.request
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser


class UnsafeURLError(ValueError):
    """Raised when a URL targets a disallowed scheme, localhost, or private network."""


class SiteRateLimitError(RuntimeError):
    """Raised when per-host request limit is exceeded."""

    def __init__(self, message: str, *, retry_after_s: float = 0.0) -> None:
        super().__init__(message)
        self.retry_after_s = retry_after_s


_RATE_LOCK = threading.Lock()
_RATE_HISTORY: dict[str, deque[float]] = {}


def reset_site_rate_limits() -> None:
    """Clear per-host rate-limit counters (mainly for tests)."""
    with _RATE_LOCK:
        _RATE_HISTORY.clear()


def check_site_rate_limit(url: str, *, max_requests: int = 30, window_s: float = 60.0) -> None:
    """Enforce a sliding-window per-host request limit."""
    if max_requests <= 0:
        return
    host = (urlparse(url).hostname or "").strip().lower()
    if not host:
        return
    now = time.monotonic()
    cutoff = now - window_s
    with _RATE_LOCK:
        dq = _RATE_HISTORY.setdefault(host, deque())
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= max_requests:
            retry_after = max(0.1, (dq[0] + window_s) - now)
            raise SiteRateLimitError(
                f"per-site request limit exceeded for {host} ({max_requests} per {window_s:.0f}s)",
                retry_after_s=retry_after,
            )
        dq.append(now)


_ALLOWED_SCHEMES = {"http", "https"}
_BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "metadata.google.internal"}

_ROBOTS_LOCK = threading.Lock()
_ROBOTS_CACHE: dict[str, tuple[float, RobotFileParser | None]] = {}
_ROBOTS_TTL_S = 300.0


def _is_disallowed_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def resolve_public_url(
    url: str, *, allow_private: bool = False
) -> tuple[str, tuple[str, int, str] | None]:
    """Validate URL safety and return (clean_url, (host, port, pinned_ip) | None)."""
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise UnsafeURLError(f"Disallowed URL scheme: {parsed.scheme!r}")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise UnsafeURLError("URL is missing a hostname")

    if allow_private:
        return url.strip(), None

    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".local"):
        raise UnsafeURLError(f"Blocked internal hostname: {hostname}")

    try:
        if _is_disallowed_ip(hostname):
            raise UnsafeURLError(f"Blocked private/loopback IP: {hostname}")
        return url.strip(), None
    except ValueError:
        pass

    port = parsed.port or (443 if scheme == "https" else 80)
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeURLError(f"Could not resolve hostname {hostname}: {exc}") from exc

    pinned_ip: str | None = None
    for _family, _type, _proto, _canon, sockaddr in addr_info:
        ip_str = sockaddr[0]
        if _is_disallowed_ip(ip_str):
            raise UnsafeURLError(f"Hostname {hostname} resolves to disallowed IP {ip_str}")
        if pinned_ip is None:
            pinned_ip = ip_str

    pin = (hostname, port, pinned_ip) if pinned_ip else None
    return url.strip(), pin


def validate_public_url(url: str, *, allow_private: bool = False) -> str:
    """Validate that a URL is http(s) and does not resolve to localhost or private IPs."""
    clean_url, _pin = resolve_public_url(url, allow_private=allow_private)
    return clean_url


def is_allowed_by_robots(
    url: str,
    *,
    user_agent: str = "*",
    timeout_s: float = 4.0,
    ttl_s: float = _ROBOTS_TTL_S,
    allow_private: bool = False,
) -> bool:
    """Check robots.txt for the URL's origin with a short-lived per-host cache."""
    parsed = urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    now = time.time()
    with _ROBOTS_LOCK:
        entry = _ROBOTS_CACHE.get(origin)
        if entry is not None and (now - entry[0]) <= ttl_s:
            cached = entry[1]
            return True if cached is None else cached.can_fetch(user_agent, url)

    robots_url = f"{origin}/robots.txt"
    rp: RobotFileParser | None = RobotFileParser()
    try:
        from curl_cffi import CurlOpt
        from curl_cffi import requests as curl_requests

        current_url = robots_url
        raw = ""
        with curl_requests.Session() as sess:
            for _hop in range(4):
                _, pin = resolve_public_url(current_url, allow_private=allow_private)
                curl = getattr(sess, "curl", None)
                if pin is not None and curl is not None:
                    host, port, ip = pin
                    curl.setopt(CurlOpt.RESOLVE, [f"{host}:{port}:{ip}"])
                try:
                    resp = sess.get(
                        current_url,
                        headers={"User-Agent": "HybridBrowser/0.1"},
                        timeout=timeout_s,
                        allow_redirects=False,
                    )
                finally:
                    if pin is not None and curl is not None:
                        try:
                            curl.setopt(CurlOpt.RESOLVE, [f"-{pin[0]}:{pin[1]}"])
                        except Exception:
                            pass
                st = int(getattr(resp, "status_code", 200) or 200)
                if st in (301, 302, 303, 307, 308):
                    hdrs = getattr(resp, "headers", {}) or {}
                    loc = hdrs.get("location") or hdrs.get("Location")
                    if not loc:
                        break
                    current_url = urljoin(current_url, str(loc))
                    continue
                if st >= 400:
                    rp = None
                else:
                    raw = (getattr(resp, "text", "") or "")[: 256 * 1024]
                break
        if rp is not None:
            rp.parse(raw.splitlines())
    except ImportError:
        try:
            req = urllib.request.Request(robots_url, headers={"User-Agent": "HybridBrowser/0.1"})
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                raw = resp.read(256 * 1024).decode("utf-8", errors="replace")
            rp.parse(raw.splitlines())
        except Exception:
            rp = None
    except Exception:
        rp = None
    with _ROBOTS_LOCK:
        _ROBOTS_CACHE[origin] = (now, rp)

    if rp is None:
        return True
    return rp.can_fetch(user_agent, url)


_WRAPPER_TAG_RE = re.compile(r"<\s*(/?)\s*untrusted_page_content\b([^>]*)>", re.IGNORECASE)
_BIDI_AND_TAG_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")


def sanitize_untrusted_text(content: str) -> str:
    """Strip bidi/tag spoofing chars (keeping ZWNJ/ZWJ) and escape wrapper tags."""
    cleaned = _BIDI_AND_TAG_RE.sub("", content)
    return _WRAPPER_TAG_RE.sub(r"&lt;\1untrusted_page_content\2&gt;", cleaned)


def wrap_untrusted_content(content: str, *, source_url: str) -> str:
    """Frame fetched page content as untrusted data for AI consumers."""
    safe_url = source_url.replace('"', "'")
    safe_content = sanitize_untrusted_text(content)
    return (
        f'<untrusted_page_content source="{safe_url}">\n'
        f"{safe_content}\n"
        f"</untrusted_page_content>"
    )


HARDENING_INIT_SCRIPT = """
(() => {
  try {
    Object.defineProperty(window, 'RTCPeerConnection', { value: undefined, configurable: false });
    Object.defineProperty(window, 'webkitRTCPeerConnection', { value: undefined, configurable: false });
    Object.defineProperty(window, 'mozRTCPeerConnection', { value: undefined, configurable: false });
  } catch (e) {}
  try {
    Object.defineProperty(navigator, 'serviceWorker', { value: undefined, configurable: false });
  } catch (e) {}
})();
"""


def install_playwright_safety_route(page: object, *, on_blocked: object = None) -> None:
    """Block Playwright navigations, redirects, and subresources to private/unsafe URLs."""
    ctx = getattr(page, "context", None)
    if ctx is not None and hasattr(ctx, "new_cdp_session"):
        cdp = ctx.new_cdp_session(page)  # type: ignore[attr-defined]
        cdp.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})

        def _on_paused(ev: dict) -> None:
            req_id = ev["requestId"]
            req_url = (ev.get("request") or {}).get("url", "")
            if req_url == "about:blank":
                try:
                    cdp.send("Fetch.continueRequest", {"requestId": req_id})
                except Exception:
                    pass
                return
            try:
                validate_public_url(req_url)
            except UnsafeURLError as exc:
                if callable(on_blocked) and ev.get("resourceType") == "Document":
                    on_blocked(str(exc))
                try:
                    cdp.send("Fetch.failRequest", {"requestId": req_id, "errorReason": "AccessDenied"})
                except Exception:
                    pass
                return
            try:
                cdp.send("Fetch.continueRequest", {"requestId": req_id})
            except Exception:
                pass

        cdp.on("Fetch.requestPaused", _on_paused)
        return

    def _handle_route(route: object) -> None:
        req = getattr(route, "request", None)
        req_url = getattr(req, "url", "") if req is not None else ""
        if req_url == "about:blank":
            route.continue_()  # type: ignore[attr-defined]
            return
        try:
            validate_public_url(req_url)
        except UnsafeURLError as exc:
            if callable(on_blocked) and req is not None and req.is_navigation_request():
                on_blocked(str(exc))
            route.abort("accessdenied")  # type: ignore[attr-defined]
            return
        route.continue_()  # type: ignore[attr-defined]

    page.route("**/*", _handle_route)  # type: ignore[attr-defined]
