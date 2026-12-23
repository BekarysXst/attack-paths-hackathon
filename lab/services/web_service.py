"""Educational web service running on node `web` (0.0.0.0:8080) implementing `web_health`."""

from __future__ import annotations

import os

try:
    from lab.services.common import JsonRequestHandler, http_get_json, serve_forever
except ImportError:
    from common import JsonRequestHandler, http_get_json, serve_forever


def get_app_url() -> str:
    return os.environ.get("APP_URL", "http://172.29.0.14:8000").rstrip("/")


def get_timeout_sec() -> float:
    return float(os.environ.get("REQUEST_TIMEOUT_SEC", "5.0"))


class WebRequestHandler(JsonRequestHandler):
    """HTTP handler performing live `web -> app -> db` queries."""

    def do_GET(self) -> None:
        if self.path == "/":
            self.send_json(
                200,
                {
                    "status": "ok",
                    "service": "web",
                    "endpoints": ["/healthz", "/items"],
                },
            )
            return

        if self.path not in ("/healthz", "/items"):
            self.send_json(404, {"status": "error", "service": "web", "detail": "not_found"})
            return

        app_url = get_app_url()
        timeout_sec = get_timeout_sec()
        try:
            status_code, payload = http_get_json(f"{app_url}/items", timeout_sec=timeout_sec)
        except RuntimeError as err:
            self.send_json(
                503,
                {
                    "status": "error",
                    "operation": "web_health",
                    "service": "web",
                    "detail": str(err),
                },
            )
            return

        items = payload.get("items")
        if (
            status_code != 200
            or payload.get("status") != "ok"
            or not isinstance(items, list)
            or len(items) == 0
        ):
            self.send_json(
                503,
                {
                    "status": "error",
                    "operation": "web_health",
                    "service": "web",
                    "detail": payload.get("detail", "app_or_db_unavailable"),
                },
            )
            return

        self.send_json(
            200,
            {
                "status": "ok",
                "operation": "web_health",
                "service": "web",
                "chain": ["web", "app", "db"],
                "count": len(items),
                "items": items,
                "sha256": payload.get("sha256"),
            },
        )


def main() -> None:
    host = os.environ.get("WEB_HOST", "0.0.0.0")
    port = int(os.environ.get("WEB_PORT", "8080"))
    serve_forever(host, port, WebRequestHandler, "web_service")


if __name__ == "__main__":
    main()
