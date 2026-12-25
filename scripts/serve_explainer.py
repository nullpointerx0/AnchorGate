"""Serve the static explainer on this computer only."""

from __future__ import annotations

import argparse
import errno
import sys
import webbrowser
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

HOST = "127.0.0.1"
DEFAULT_PORT = 8090
SITE = Path(__file__).resolve().parents[1] / "explainer"
ASSETS = {
    "/index.html", "/data.json", "/explainer.js", "/styles.css", "/mark.svg",
    "/fonts/Geist.ttf", "/fonts/GeistMono.ttf",
}


class ExplainerHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(SITE), **kwargs)

    def send_head(self):
        path = urlsplit(self.path).path
        if path == "/":
            path = "/index.html"
        if path not in ASSETS or SITE.resolve() not in (SITE / path[1:]).resolve().parents:
            self.send_error(HTTPStatus.NOT_FOUND)
            return None
        self.path = path
        return super().send_head()


class ExplainerServer(ThreadingHTTPServer):
    allow_reuse_address = sys.platform != "win32"


def make_server(port: int) -> ExplainerServer:
    return ExplainerServer((HOST, port), ExplainerHandler)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"loopback port (default {DEFAULT_PORT})")
    parser.add_argument("--open", action="store_true", help="open the page in the default browser")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    try:
        server = make_server(args.port)
    except OSError as error:
        if error.errno == errno.EADDRINUSE or getattr(error, "winerror", None) == 10048:
            parser.exit(1, f"Port {args.port} is already in use. Choose another port with --port.\n")
        parser.exit(1, f"Could not start the explainer on {HOST}:{args.port}. {error}\n")
    with server:
        url = f"http://{HOST}:{args.port}/"
        print(f"AnchorGate explainer is ready at {url} (Ctrl+C to stop).", flush=True)
        if args.open and not webbrowser.open(url):
            print(f"Open {url} in your browser.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
