"""Local SSRF-safe HTTP/CONNECT proxy that connects only to validated IPs."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import select
import socket
import threading
from typing import Callable
from urllib.parse import urlparse

from hybrid_browser import safety
from hybrid_browser.safety import UnsafeURLError


class _SSRFSafeHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, RequestHandlerClass, on_blocked: Callable[[str], None] | None = None):
        self.on_blocked = on_blocked
        super().__init__(server_address, RequestHandlerClass)


def _resolve_target(url: str) -> tuple[str, int, str]:
    """Validate URL once and return (host, port, ip_to_connect)."""
    clean_url, pin = safety.resolve_public_url(url)
    if pin is not None:
        return pin
    parsed = urlparse(clean_url)
    host = (parsed.hostname or "").strip().lower()
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    return host, port, host


def _relay_bidirectional(sock_a: socket.socket, sock_b: socket.socket) -> None:
    """Relay bytes between two sockets until either side closes."""
    sockets = [sock_a, sock_b]
    while True:
        readable, _, exceptional = select.select(sockets, [], sockets, 30.0)
        if exceptional or not readable:
            break
        for src in readable:
            dst = sock_b if src is sock_a else sock_a
            try:
                data = src.recv(65536)
            except OSError:
                return
            if not data:
                return
            try:
                dst.sendall(data)
            except OSError:
                return


class _ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle(self) -> None:
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError, OSError):
            pass

    def _notify_blocked(self, reason: str) -> None:
        cb = getattr(self.server, "on_blocked", None)
        if callable(cb):
            cb(reason)

    def _send_403(self, reason: str) -> None:
        body = f"Blocked by SSRF proxy: {reason}".encode("utf-8", errors="replace")
        self.send_response(403, "Forbidden")
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_CONNECT(self) -> None:
        target = self.path.strip()
        if ":" in target:
            host, port_str = target.rsplit(":", 1)
            try:
                port = int(port_str)
            except ValueError:
                self._send_403(f"invalid CONNECT port: {target}")
                return
        else:
            host, port = target, 443

        try:
            _host, target_port, pinned_ip = _resolve_target(f"https://{host}:{port}")
        except UnsafeURLError as exc:
            self._notify_blocked(str(exc))
            self._send_403(str(exc))
            return

        try:
            upstream = socket.create_connection((pinned_ip, target_port), timeout=15.0)
        except OSError as exc:
            self.send_error(502, f"Bad Gateway: {exc}")
            return

        try:
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
            _relay_bidirectional(self.connection, upstream)
        finally:
            upstream.close()

    def _handle_http(self) -> None:
        self.close_connection = True
        url = self.path
        if url.startswith("/"):
            host_hdr = self.headers.get("Host", "")
            url = f"http://{host_hdr}{url}"

        try:
            _host, target_port, pinned_ip = _resolve_target(url)
        except UnsafeURLError as exc:
            self._notify_blocked(str(exc))
            self._send_403(str(exc))
            return

        parsed = urlparse(url)
        req_path = parsed.path or "/"
        if parsed.query:
            req_path = f"{req_path}?{parsed.query}"

        content_len = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(content_len) if content_len > 0 else b""

        try:
            upstream = socket.create_connection((pinned_ip, target_port), timeout=15.0)
        except OSError as exc:
            self.send_error(502, f"Bad Gateway: {exc}")
            return

        try:
            lines = [f"{self.command} {req_path} HTTP/1.1\r\n"]
            for k, v in self.headers.items():
                if k.lower() in ("proxy-connection", "connection", "upgrade"):
                    continue
                lines.append(f"{k}: {v}\r\n")
            lines.append("Connection: close\r\n\r\n")
            upstream.sendall("".join(lines).encode("latin-1", errors="replace") + body)

            while True:
                chunk = upstream.recv(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
            self.wfile.flush()
        finally:
            upstream.close()

    def do_GET(self) -> None:
        self._handle_http()

    def do_POST(self) -> None:
        self._handle_http()

    def do_HEAD(self) -> None:
        self._handle_http()

    def do_PUT(self) -> None:
        self._handle_http()

    def do_DELETE(self) -> None:
        self._handle_http()

    def do_OPTIONS(self) -> None:
        self._handle_http()

    def log_message(self, *_args) -> None:
        pass


class SSRFSafeProxy:
    """Thread-backed local HTTP/CONNECT proxy pinning each request to its validated IP."""

    def __init__(self, *, on_blocked: Callable[[str], None] | None = None) -> None:
        self._server = _SSRFSafeHTTPServer(("127.0.0.1", 0), _ProxyHandler, on_blocked=on_blocked)
        self.port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self) -> SSRFSafeProxy:
        return self

    def __exit__(self, *_args) -> None:
        self.close()
