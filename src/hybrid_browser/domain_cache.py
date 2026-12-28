"""Persistent per-domain engine hint cache for faster repeat routing."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

DEFAULT_CACHE_PATH = Path(
    os.environ.get("HYBRID_BROWSER_CACHE", "~/.cache/hybrid-browser/domain_hints.json")
).expanduser()

_LOCK = threading.Lock()
_DEFAULT_TTL_S = 86400.0  # 24 hours


def _load_unlocked(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def get_preferred_engine(
    url: str,
    *,
    cache_path: Path = DEFAULT_CACHE_PATH,
    ttl_s: float = _DEFAULT_TTL_S,
) -> str | None:
    """Return the cached winning engine name for this URL's hostname, if fresh."""
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return None
    with _LOCK:
        data = _load_unlocked(cache_path)
        entry = data.get(host)
        if not isinstance(entry, dict):
            return None
        if time.time() - float(entry.get("ts", 0.0)) > ttl_s:
            return None
        engine = entry.get("engine")
        if not engine or str(engine) == "blood-browser":
            return None
        return str(engine)


def record_winning_engine(
    url: str,
    engine: str,
    *,
    cache_path: Path = DEFAULT_CACHE_PATH,
) -> None:
    """Persist the winning engine for a hostname."""
    host = (urlparse(url).hostname or "").lower()
    if not host or not engine:
        return
    with _LOCK:
        data = _load_unlocked(cache_path)
        data[host] = {"engine": engine, "ts": time.time()}
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
