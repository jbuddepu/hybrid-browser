"""Interactive browser session manager (CDP over Chrome)."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
import time
from typing import Any

from playwright.sync_api import Browser, Page, Playwright, sync_playwright

from hybrid_browser.engines.chrome_engine import DEFAULT_CHROME_BIN
from hybrid_browser.proxy import SSRFSafeProxy
from hybrid_browser.safety import (
    HARDENING_INIT_SCRIPT,
    UnsafeURLError,
    install_playwright_safety_route,
    validate_public_url,
)


class InteractiveSession:
    """Manage a persistent CDP browser session for clicking and filling forms."""

    def __init__(self, *, cdp_port: int = 9229) -> None:
        self.cdp_port = cdp_port
        self._proc: subprocess.Popen[str] | None = None
        self._pw: Playwright | None = None
        self._browser: Browser | None = None
        self._page: Page | None = None
        self._user_data_dir: str | None = None
        self._blocked_reasons: list[str] = []
        self._proxy: SSRFSafeProxy | None = None

    def ensure_page(self) -> Page:
        """Start headless Chrome CDP server if needed and return the active Page."""
        if self._page is not None and not self._page.is_closed():
            return self._page

        if self._proxy is None:
            self._proxy = SSRFSafeProxy()

        if self._proc is None or self._proc.poll() is not None:
            if self._user_data_dir is None:
                self._user_data_dir = tempfile.mkdtemp(prefix="hybrid-browser-cdp-")
            self._proc = subprocess.Popen(
                [
                    DEFAULT_CHROME_BIN,
                    "--headless=new",
                    "--disable-gpu",
                    "--no-first-run",
                    "--disable-extensions",
                    f"--proxy-server={self._proxy.url}",
                    "--proxy-bypass-list=<-loopback>",
                    "--force-webrtc-ip-handling-policy",
                    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
                    f"--remote-debugging-port={self.cdp_port}",
                    f"--user-data-dir={self._user_data_dir}",
                    "about:blank",
                ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    start_new_session=True,
                )
            time.sleep(0.8)

        if self._pw is None:
            self._pw = sync_playwright().start()

        self._browser = self._pw.chromium.connect_over_cdp(f"http://127.0.0.1:{self.cdp_port}")
        contexts = self._browser.contexts
        ctx = contexts[0] if contexts else self._browser.new_context(service_workers="block")
        if hasattr(ctx, "add_init_script"):
            ctx.add_init_script(HARDENING_INIT_SCRIPT)
        self._page = ctx.pages[0] if ctx.pages else ctx.new_page()
        install_playwright_safety_route(self._page, on_blocked=self._blocked_reasons.append)
        return self._page

    def _assert_safe_page(self, page: Page) -> None:
        if self._blocked_reasons:
            reason = self._blocked_reasons.pop(0)
            self._blocked_reasons.clear()
            raise UnsafeURLError(reason)
        current = getattr(page, "url", "") or ""
        if current and current != "about:blank":
            validate_public_url(current)

    def goto(self, url: str) -> dict[str, Any]:
        safe_url = validate_public_url(url)
        page = self.ensure_page()
        self._blocked_reasons.clear()
        for attempt in range(2):
            try:
                page.goto(safe_url, wait_until="domcontentloaded", timeout=20000)
                break
            except Exception as exc:
                if attempt == 0 and not self._blocked_reasons and "interrupted by another navigation" in str(exc):
                    page.wait_for_timeout(100)
                    continue
                self._assert_safe_page(page)
                raise exc
        self._assert_safe_page(page)
        return {"url": page.url, "title": page.title()}

    def list_forms(self) -> list[dict[str, Any]]:
        page = self.ensure_page()
        self._assert_safe_page(page)
        return page.evaluate(
            """() => Array.from(document.querySelectorAll('input, textarea, select, button')).map((el) => ({
                tag: el.tagName.toLowerCase(),
                type: el.getAttribute('type') || '',
                name: el.getAttribute('name') || '',
                id: el.id || '',
                placeholder: el.getAttribute('placeholder') || '',
                text: (el.innerText || '').trim().slice(0, 60)
            }))"""
        )

    def fill(self, selector: str, value: str) -> str:
        page = self.ensure_page()
        self._assert_safe_page(page)
        self._blocked_reasons.clear()
        page.fill(selector, value, timeout=10000)
        if hasattr(page, "wait_for_timeout"):
            page.wait_for_timeout(150)
        self._assert_safe_page(page)
        return f"Filled {selector}"

    def click(self, selector: str) -> str:
        page = self.ensure_page()
        self._assert_safe_page(page)
        self._blocked_reasons.clear()
        page.click(selector, timeout=10000)
        if hasattr(page, "wait_for_timeout"):
            page.wait_for_timeout(150)
        self._assert_safe_page(page)
        return f"Clicked {selector}"

    def screenshot(self, output_path: str) -> str:
        page = self.ensure_page()
        self._assert_safe_page(page)
        page.screenshot(path=output_path, full_page=True)
        self._assert_safe_page(page)
        return output_path

    def close(self) -> None:
        if self._browser is not None:
            try:
                self._browser.close()
            except Exception:
                pass
            self._browser = None
        if self._pw is not None:
            try:
                self._pw.stop()
            except Exception:
                pass
            self._pw = None
        if self._proc is not None:
            if self._proc.poll() is None:
                try:
                    os.killpg(self._proc.pid, signal.SIGTERM)
                except Exception:
                    self._proc.terminate()
                try:
                    self._proc.wait(timeout=3)
                except Exception:
                    try:
                        os.killpg(self._proc.pid, signal.SIGKILL)
                    except Exception:
                        kill_fn = getattr(self._proc, "kill", None)
                        if callable(kill_fn):
                            kill_fn()
                    try:
                        self._proc.wait(timeout=2)
                    except Exception:
                        pass
            self._proc = None
        if self._user_data_dir is not None:
            for _ in range(10):
                shutil.rmtree(self._user_data_dir, ignore_errors=True)
                if not os.path.exists(self._user_data_dir):
                    break
                time.sleep(0.05)
            self._user_data_dir = None
        if self._proxy is not None:
            self._proxy.close()
            self._proxy = None
            self._proc = None
        self._page = None
