"""Disposable HTTP fixture for the isolated Docker client rehearsal."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
import time


class Handler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200 if self.path == "/" else 404)
        self.end_headers()

    def reply(self, value):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(value).encode())

    def do_GET(self):
        if self.path == "/api/v1/time":
            self.reply({"unix_time": time.time()})
        elif self.path == "/api/version":
            self.reply({"version": "0.40.26"})
        elif self.path == "/":
            self.reply({})
        elif self.path == "/api/tags":
            time.sleep(2)
            self.reply({"models": []})
        else:
            self.send_error(404)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path in ("/upload", "/mcp") or self.path.endswith("/proclog"):
            self.reply({})
            return
        if self.path != "/v1/chat/completions":
            self.send_error(404)
            return
        request = json.loads(body)
        envelope = {"id": "chatcmpl-fixture", "created": 1, "model": "qwen3:4b"}
        if not request.get("stream"):
            self.reply(envelope | {"object": "chat.completion", "choices": [
                {"index": 0, "message": {"role": "assistant", "content": "Fixture reply"}, "finish_reason": "stop"}
            ]})
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for delta, reason in [({"role": "assistant", "content": "Fixture reply"}, None), ({}, "stop")]:
            chunk = envelope | {"object": "chat.completion.chunk", "choices": [
                {"index": 0, "delta": delta, "finish_reason": reason}
            ]}
            self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
            self.wfile.flush()
            time.sleep(1)
        self.wfile.write(b"data: [DONE]\n\n")


if __name__ == "__main__":
    servers = [ThreadingHTTPServer(("0.0.0.0", port), Handler) for port in (8080, 11434, 18080)]
    for server in servers[:-1]:
        Thread(target=server.serve_forever, daemon=True).start()
    servers[-1].serve_forever()
