"""Shared pure-stdlib helpers for educational lab node services."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import signal
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


def canonical_items_sha256(items: list[dict[str, Any]]) -> str:
    """Compute deterministic SHA-256 hex digest for ordered item records."""
    encoded = json.dumps(
        items,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def bytes_sha256(data: bytes) -> str:
    """Compute SHA-256 hex digest for raw bytes."""
    return hashlib.sha256(data).hexdigest()


def saved_login() -> str | None:
    """Read the saved `user:secret` pair of this node; None when there is no such file."""
    path = os.environ.get("DB_LOGIN_FILE")
    if not path:
        return None
    try:
        return Path(path).read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def http_get_json(
    url: str, *, timeout_sec: float = 3.0, login: str | None = None
) -> tuple[int, dict[str, Any]]:
    """Perform a direct HTTP GET (ignoring proxy env vars) and parse a JSON object."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    headers = {"Accept": "application/json", "Connection": "close"}
    if login is not None:
        headers["Authorization"] = "Basic " + base64.b64encode(login.encode()).decode("ascii")
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(request, timeout=timeout_sec) as response:
            status = int(response.status)
            raw_body = response.read()
    except urllib.error.HTTPError as err:
        raw_body = err.read()
        try:
            parsed_err = json.loads(raw_body.decode("utf-8"))
            if isinstance(parsed_err, dict):
                return int(err.code), parsed_err
        except Exception:
            pass
        raise RuntimeError(f"upstream HTTP {err.code} from {url}") from err
    except (urllib.error.URLError, TimeoutError, OSError) as err:
        raise RuntimeError(f"upstream connection failed for {url}: {err}") from err

    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise RuntimeError(f"invalid JSON response from {url}") from err

    if not isinstance(parsed, dict):
        raise RuntimeError(f"expected JSON object from {url}")
    return status, parsed


class JsonRequestHandler(BaseHTTPRequestHandler):
    """Base HTTP handler returning structured JSON payloads."""

    protocol_version = "HTTP/1.1"

    def send_json(self, status_code: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        host, port = self.server.server_address[:2]
        msg = format % args
        sys.stdout.write(f"[{host}:{port}] {msg}\n")
        sys.stdout.flush()


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    """Threaded HTTP server with address reuse and daemon worker threads."""

    allow_reuse_address = True
    daemon_threads = True


def serve_forever(
    host: str,
    port: int,
    handler_cls: type[BaseHTTPRequestHandler],
    service_name: str,
) -> None:
    """Start HTTP server and handle SIGINT/SIGTERM gracefully."""
    server = ReusableThreadingHTTPServer((host, port), handler_cls)

    def _request_shutdown(signum: int, _frame: object) -> None:
        sys.stdout.write(f"[{service_name}] received signal {signum}, shutting down\n")
        sys.stdout.flush()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _request_shutdown)
    signal.signal(signal.SIGINT, _request_shutdown)

    sys.stdout.write(f"[{service_name}] listening on {host}:{port}\n")
    sys.stdout.flush()
    try:
        server.serve_forever()
    finally:
        server.server_close()
