"""Shared data models for Hybrid Browser."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class FetchResult:
    """Result from fetching a URL through one or more browser engines."""

    url: str
    ok: bool
    engine: str
    status: str = "ok"  # "ok" | "blocked" | "rate_limited" | "error"
    http_status: int | None = None
    retry_after_s: float | None = None
    markdown: str = ""
    html: str = ""
    error: str = ""
    elapsed_ms: float = 0.0
    peak_rss_mb: float = 0.0
    attempts: list[str] = field(default_factory=list)
    attempts_detail: list[dict] = field(default_factory=list)

    @property
    def markdown_bytes(self) -> int:
        return len(self.markdown.encode("utf-8"))

    @property
    def estimated_tokens(self) -> int:
        return max(1, len(self.markdown) // 4) if self.markdown else 0
