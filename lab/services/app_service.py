"""Educational application API service running on node `app` (0.0.0.0:8000)."""

from __future__ import annotations

import os

try:
    from lab.services.common import JsonRequestHandler, http_get_json, saved_login, serve_forever
except ImportError:
    from common import JsonRequestHandler, http_get_json, saved_login, serve_forever


def get_db_url() -> str:
    return os.environ.get("DB_URL", "http://172.30.0.16:5432").rstrip("/")


def get_timeout_sec() -> float:
    return float(os.environ.get("REQUEST_TIMEOUT_SEC", "3.0"))


class AppRequestHandler(JsonRequestHandler):
    """HTTP handler querying `db` in the `core` network and returning control items."""

    def do_GET(self) -> None:
        if self.path not in ("/healthz", "/items"):
            self.send_json(404, {"status": "error", "service": "app", "detail": "not_found"})
            return

        db_url = get_db_url()
        timeout_sec = get_timeout_sec()
        try:
            status_code, payload = http_get_json(
                f"{db_url}/items", timeout_sec=timeout_sec, login=saved_login()
            )
        except RuntimeError as err:
            self.send_json(503, {"status": "error", "service": "app", "detail": str(err)})
            return

        items = payload.get("items")
        if status_code != 200 or payload.get("status") != "ok" or not isinstance(items, list):
            self.send_json(
                503,
                {
                    "status": "error",
                    "service": "app",
                    "detail": payload.get("detail", "db_unavailable"),
                },
            )
            return

        if len(items) == 0:
            self.send_json(
                503,
                {"status": "error", "service": "app", "detail": "empty_control_dataset"},
            )
            return

        if self.path == "/healthz":
            self.send_json(
                200,
                {
                    "status": "ok",
                    "service": "app",
                    "db_status": "ok",
                    "count": len(items),
                    "sha256": payload.get("sha256"),
                },
            )
            return

        self.send_json(
            200,
            {
                "status": "ok",
                "service": "app",
                "source": "app->db",
                "count": len(items),
                "items": items,
                "sha256": payload.get("sha256"),
            },
        )


def main() -> None:
    host = os.environ.get("APP_HOST", "0.0.0.0")
    port = int(os.environ.get("APP_PORT", "8000"))
    serve_forever(host, port, AppRequestHandler, "app_service")


if __name__ == "__main__":
    main()
