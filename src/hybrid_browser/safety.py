"""SSRF, robots.txt, and prompt-injection safety guardrails."""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
import urllib.request
from urllib.parse import urlparse
from urllib.robotparser import RobotFileParser


class UnsafeURLError(ValueError):
    """Raised when a URL targets a disallowed scheme, localhost, or private network."""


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


def validate_public_url(url: str, *, allow_private: bool = False) -> str:
    """Validate that a URL is http(s) and does not resolve to localhost or private IPs."""
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise UnsafeURLError(f"Disallowed URL scheme: {parsed.scheme!r}")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise UnsafeURLError("URL is missing a hostname")

    if allow_private:
        return url.strip()

    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".local"):
        raise UnsafeURLError(f"Blocked internal hostname: {hostname}")

    try:
        if _is_disallowed_ip(hostname):
            raise UnsafeURLError(f"Blocked private/loopback IP: {hostname}")
        return url.strip()
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeURLError(f"Could not resolve hostname {hostname}: {exc}") from exc

    for _family, _type, _proto, _canon, sockaddr in addr_info:
        ip_str = sockaddr[0]
        if _is_disallowed_ip(ip_str):
            raise UnsafeURLError(f"Hostname {hostname} resolves to disallowed IP {ip_str}")

    return url.strip()


def is_allowed_by_robots(
    url: str,
    *,
    user_agent: str = "*",
    timeout_s: float = 4.0,
    ttl_s: float = _ROBOTS_TTL_S,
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
        req = urllib.request.Request(robots_url, headers={"User-Agent": "HybridBrowser/0.1"})
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read(256 * 1024).decode("utf-8", errors="replace")
        rp.parse(raw.splitlines())
    except Exception:
        rp = None
    with _ROBOTS_LOCK:
        _ROBOTS_CACHE[origin] = (now, rp)

    if rp is None:
        return True
    return rp.can_fetch(user_agent, url)


def wrap_untrusted_content(content: str, *, source_url: str) -> str:
    """Frame fetched page content as untrusted data for AI consumers."""
    safe_url = source_url.replace('"', "'")
    return (
        f'<untrusted_page_content source="{safe_url}">\n'
        f"{content}\n"
        f"</untrusted_page_content>"
    )
