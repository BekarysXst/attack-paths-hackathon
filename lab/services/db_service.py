"""Educational SQLite database service running on node `db` (172.30.0.16:5432)."""

from __future__ import annotations

import os
import sqlite3
import threading
from pathlib import Path
from typing import Any

try:
    from lab.services.common import (
        JsonRequestHandler,
        bytes_sha256,
        canonical_items_sha256,
        serve_forever,
    )
except ImportError:
    from common import (
        JsonRequestHandler,
        bytes_sha256,
        canonical_items_sha256,
        serve_forever,
    )

CONTROL_ITEMS: tuple[tuple[int, str, str, str, str], ...] = (
    (1, "EDU-001", "Учебный стендовый узел конфигурации", "baseline", "ctrl-001"),
    (2, "EDU-002", "Журнал контрольных проверок доступа", "audit", "ctrl-002"),
    (3, "EDU-003", "Реестр допустимых рабочих операций", "operations", "ctrl-003"),
    (4, "EDU-004", "Контрольная запись веб-витрины", "web", "ctrl-004"),
    (5, "EDU-005", "Контрольная запись резервного копирования", "backup", "ctrl-005"),
)

_DB_LOCK = threading.Lock()


def get_db_path() -> Path:
    return Path(os.environ.get("DB_PATH", "/tmp/lab-db/control.sqlite3"))


def init_database(db_path: Path) -> None:
    """Create schema and seed the control dataset if empty."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with _DB_LOCK, sqlite3.connect(db_path, timeout=5.0) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS items (
                id INTEGER PRIMARY KEY,
                code TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                checksum_note TEXT NOT NULL
            )
            """
        )
        row = conn.execute("SELECT COUNT(*) FROM items").fetchone()
        if row is not None and int(row[0]) == 0:
            conn.executemany(
                "INSERT INTO items (id, code, title, category, checksum_note) "
                "VALUES (?, ?, ?, ?, ?)",
                CONTROL_ITEMS,
            )
        conn.commit()


def fetch_items(db_path: Path) -> list[dict[str, Any]]:
    """Read ordered control items from SQLite."""
    with _DB_LOCK, sqlite3.connect(db_path, timeout=5.0) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, code, title, category, checksum_note FROM items ORDER BY id ASC"
        ).fetchall()
        return [dict(r) for r in rows]


def build_dump(db_path: Path) -> tuple[str, str, str, int]:
    """Produce a consistent SQL dump plus dump SHA-256 and items SHA-256."""
    with _DB_LOCK, sqlite3.connect(db_path, timeout=5.0) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, code, title, category, checksum_note FROM items ORDER BY id ASC"
        ).fetchall()
        items = [dict(r) for r in rows]
        dump_sql = "\n".join(conn.iterdump()) + "\n"
    dump_sha256 = bytes_sha256(dump_sql.encode("utf-8"))
    items_sha256 = canonical_items_sha256(items)
    return dump_sql, dump_sha256, items_sha256, len(items)


class DbRequestHandler(JsonRequestHandler):
    """HTTP handler for control item queries and backup dumps."""

    def do_GET(self) -> None:
        db_path = get_db_path()
        try:
            if self.path == "/healthz":
                items = fetch_items(db_path)
                self.send_json(
                    200,
                    {
                        "status": "ok",
                        "service": "db",
                        "item_count": len(items),
                        "items_sha256": canonical_items_sha256(items),
                    },
                )
                return

            if self.path == "/items":
                items = fetch_items(db_path)
                self.send_json(
                    200,
                    {
                        "status": "ok",
                        "service": "db",
                        "count": len(items),
                        "items": items,
                        "sha256": canonical_items_sha256(items),
                    },
                )
                return

            if self.path == "/dump":
                dump_sql, dump_sha256, items_sha256, item_count = build_dump(db_path)
                self.send_json(
                    200,
                    {
                        "status": "ok",
                        "service": "db",
                        "format": "sqlite_sql",
                        "dump_sql": dump_sql,
                        "sha256": dump_sha256,
                        "items_sha256": items_sha256,
                        "item_count": item_count,
                    },
                )
                return

            self.send_json(404, {"status": "error", "service": "db", "detail": "not_found"})
        except Exception as err:
            self.send_json(503, {"status": "error", "service": "db", "detail": str(err)})

    def do_POST(self) -> None:
        if self.path == "/dump":
            self.do_GET()
            return
        self.send_json(404, {"status": "error", "service": "db", "detail": "not_found"})


def main() -> None:
    host = os.environ.get("DB_HOST", "172.30.0.16")
    port = int(os.environ.get("DB_PORT", "5432"))
    init_database(get_db_path())
    serve_forever(host, port, DbRequestHandler, "db_service")


if __name__ == "__main__":
    main()
