"""Inert loopback-only sink; discards all request bodies."""
from __future__ import annotations
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        if self.path != "/upload":
            self.send_error(404)
            return
        remaining = int(self.headers.get("Content-Length", "0"))
        while remaining:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                break
            remaining -= len(chunk)
        self.send_response(204)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


class DualStackServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


def run(port: int = 18080, demo_mode: bool = False) -> None:
    host = '::' if demo_mode else '127.0.0.1'
    if demo_mode:
        try:
            server = DualStackServer((host, port), Handler)
        except OSError:
            host = '0.0.0.0'
            server = ThreadingHTTPServer((host, port), Handler)
    else:
        server = ThreadingHTTPServer((host, port), Handler)
    print(f"[sink] listening on {host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
