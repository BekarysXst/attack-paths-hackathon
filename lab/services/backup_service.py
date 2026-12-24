"""Educational backup & isolated restore verification service on `bak` (172.28.0.15:9090)."""

from __future__ import annotations

import itertools
import os
import sqlite3
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

try:
    from lab.services.common import (
        JsonRequestHandler,
        bytes_sha256,
        canonical_items_sha256,
        http_get_json,
        saved_login,
        serve_forever,
    )
except ImportError:
    from common import (
        JsonRequestHandler,
        bytes_sha256,
        canonical_items_sha256,
        http_get_json,
        saved_login,
        serve_forever,
    )

_BACKUP_SEQ = itertools.count(1)
_BACKUP_LOCK = threading.Lock()


def get_db_url() -> str:
    return os.environ.get("DB_URL", "http://172.30.0.16:5432").rstrip("/")


def get_backup_dir() -> Path:
    return Path(os.environ.get("BACKUP_DIR", "/tmp/lab-backups"))


def get_timeout_sec() -> float:
    return float(os.environ.get("REQUEST_TIMEOUT_SEC", "5.0"))


def perform_backup_and_verify() -> dict[str, Any]:
    """Pull SQL dump from `db`, persist to `/tmp/lab-backups/`, and verify in a temp dir."""
    db_url = get_db_url()
    timeout_sec = get_timeout_sec()
    status_code, dump_payload = http_get_json(
        f"{db_url}/dump", timeout_sec=timeout_sec, login=saved_login()
    )

    if status_code != 200 or dump_payload.get("status") != "ok":
        raise RuntimeError(str(dump_payload.get("detail", "db_dump_failed")))

    dump_sql = dump_payload.get("dump_sql")
    expected_dump_sha256 = dump_payload.get("sha256")
    expected_items_sha256 = dump_payload.get("items_sha256")
    expected_count = dump_payload.get("item_count")

    if not isinstance(dump_sql, str) or not dump_sql.strip():
        raise RuntimeError("received empty dump_sql from db")
    if not isinstance(expected_dump_sha256, str) or not isinstance(expected_items_sha256, str):
        raise RuntimeError("missing sha256 metadata from db")
    if not isinstance(expected_count, int) or expected_count <= 0:
        raise RuntimeError("invalid item_count from db")

    dump_bytes = dump_sql.encode("utf-8")
    actual_dump_sha256 = bytes_sha256(dump_bytes)
    if actual_dump_sha256 != expected_dump_sha256:
        raise RuntimeError("dump sha256 mismatch before writing backup")

    backup_dir = get_backup_dir()
    with _BACKUP_LOCK:
        backup_dir.mkdir(parents=True, exist_ok=True)
        seq = next(_BACKUP_SEQ)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        backup_file = backup_dir / f"backup-{stamp}-{seq:04d}.sql"
        checksum_file = backup_dir / f"backup-{stamp}-{seq:04d}.sha256"
        backup_file.write_bytes(dump_bytes)
        checksum_file.write_text(f"{actual_dump_sha256}  {backup_file.name}\n", encoding="utf-8")

    # Verify checksum and restore database contents inside an isolated temporary area.
    with tempfile.TemporaryDirectory(prefix="backup-verify-") as tmpdir:
        persisted_bytes = backup_file.read_bytes()
        if bytes_sha256(persisted_bytes) != expected_dump_sha256:
            raise RuntimeError("persisted backup file checksum mismatch")

        restored_db_path = Path(tmpdir) / "restored.sqlite3"
        with sqlite3.connect(restored_db_path, timeout=5.0) as conn:
            conn.executescript(persisted_bytes.decode("utf-8"))
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT id, code, title, category, checksum_note FROM items ORDER BY id ASC"
            ).fetchall()
            restored_items = [dict(r) for r in rows]

    restored_items_sha256 = canonical_items_sha256(restored_items)
    if len(restored_items) != expected_count:
        raise RuntimeError(
            f"restored row count mismatch: expected {expected_count}, got {len(restored_items)}"
        )
    if restored_items_sha256 != expected_items_sha256:
        raise RuntimeError("restored items sha256 mismatch")

    return {
        "status": "ok",
        "operation": "backup_verify",
        "service": "backup",
        "backup_file": str(backup_file),
        "dump_sha256": actual_dump_sha256,
        "items_sha256": restored_items_sha256,
        "restored_count": len(restored_items),
        "verified_in_isolated_tempdir": True,
    }


class BackupRequestHandler(JsonRequestHandler):
    """HTTP handler for backup verification requests on `mgmt`."""

    def _handle_verify(self) -> None:
        try:
            result = perform_backup_and_verify()
        except Exception as err:
            self.send_json(
                503,
                {
                    "status": "error",
                    "operation": "backup_verify",
                    "service": "backup",
                    "detail": str(err),
                },
            )
            return
        self.send_json(200, result)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self.send_json(200, {"status": "ok", "service": "backup"})
            return
        if self.path == "/backup/verify":
            self._handle_verify()
            return
        self.send_json(404, {"status": "error", "service": "backup", "detail": "not_found"})

    def do_POST(self) -> None:
        if self.path == "/backup/verify":
            self._handle_verify()
            return
        self.send_json(404, {"status": "error", "service": "backup", "detail": "not_found"})


def main() -> None:
    host = os.environ.get("BACKUP_HOST", "172.28.0.15")
    port = int(os.environ.get("BACKUP_PORT", "9090"))
    serve_forever(host, port, BackupRequestHandler, "backup_service")


if __name__ == "__main__":
    main()
