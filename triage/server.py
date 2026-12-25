"""Local server without third-party packages: python3 -m triage.server"""

import json
import os
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from .api import DASHBOARD, MAX_BODY_BYTES, SECURITY_HEADERS, TriageService
from .config import Config


class Handler(BaseHTTPRequestHandler):
    server_version = "TicketTriage"
    sys_version = ""
    timeout = 30

    def _reply(self, status: int, body: bytes, content_type: str):
        self.send_response(status)
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: dict):
        if status >= 400:
            self.close_connection = True
        self._reply(status, json.dumps(payload, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def _dispatch(self, method: str):
        url = urlsplit(self.path)
        if method == "GET" and url.path == "/":
            return self._reply(200, DASHBOARD.read_bytes(), "text/html; charset=utf-8")
        body = b""
        if method == "POST":
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._json(411, {"error": "Content-Length required"})
            if not 0 <= length <= MAX_BODY_BYTES:
                return self._json(413, {"error": "Body too large"})
            body = self.rfile.read(length)
        try:
            status, payload = self.server.service.handle(
                method, url.path, dict(parse_qsl(url.query)), self.headers.get("X-API-Key"), body)
        except Exception as error:  # log the type only: a message could contain ticket text
            print(f"internal error: {type(error).__name__}", file=sys.stderr)
            status, payload = 500, {"error": "Internal error"}
        self._json(status, payload)

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def log_message(self, format, *args):
        """Default logging prints the full request line. Keep method, path and status only."""

    def log_request(self, code="-", size="-"):
        path = urlsplit(getattr(self, "path", "")).path
        known = path if path in ("/", "/health", "/v1/triage", "/v1/kpis", "/v1/audit") else "(other)"
        print(f"{self.command} {known} {int(code) if code != '-' else '-'}", file=sys.stderr)


def make_server(service: TriageService, host: str = "127.0.0.1", port: int = 4196) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    server.service = service
    return server


def main():
    overrides = {}
    if not os.environ.get("TRIAGE_API_KEY"):
        overrides["api_key"] = secrets.token_hex(24)
    config = Config.from_env(**overrides)
    host, port = os.environ.get("TRIAGE_HOST", "127.0.0.1"), int(os.environ.get("TRIAGE_PORT", "4196"))
    server = make_server(TriageService(config), host, port)
    print(f"Ticket triage on http://{host}:{port}/  (stage: {config.rollout_stage}, log: {config.db_path})")
    if overrides:
        # The part after # stays in the browser and is never sent to the server.
        print(f"One-time key for this run. Open: http://{host}:{port}/#key={config.api_key}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
