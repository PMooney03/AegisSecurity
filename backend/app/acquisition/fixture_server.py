from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.core.config import Settings
from app.core.synthetic_mode import demo_fixture_bytes

_server: ThreadingHTTPServer | None = None
_thread: threading.Thread | None = None


class FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.split("?", 1)[0] != "/demo-fixture.py":
            self.send_response(404)
            self.end_headers()
            return
        payload = demo_fixture_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        return


def start_fixture_server(settings: Settings) -> None:
    global _server, _thread
    if settings.environment == "test" or _server is not None:
        return
    server = ThreadingHTTPServer(("127.0.0.1", settings.sentinel_fixture_port), FixtureHandler)
    thread = threading.Thread(target=server.serve_forever, name="sentinel-fixture", daemon=True)
    thread.start()
    _server = server
    _thread = thread


def stop_fixture_server() -> None:
    global _server, _thread
    if _server is not None:
        _server.shutdown()
        _server.server_close()
    _server = None
    _thread = None
