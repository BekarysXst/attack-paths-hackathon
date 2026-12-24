"""The stand itself: real keys that stay on their node and a database that asks for a login."""

from __future__ import annotations

import base64
import os
import subprocess
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from lab.services import app_service, backup_service, db_service

ROOT = Path(__file__).resolve().parents[1]
NODES = ("ws", "web", "dev", "app", "bak", "db")


@pytest.fixture
def db_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    monkeypatch.setenv("DB_PATH", str(tmp_path / "control.sqlite3"))
    monkeypatch.setenv("DB_APP_LOGIN", "app-secret")
    monkeypatch.setenv("DB_BACKUP_LOGIN", "backup-secret")
    db_service.init_database(tmp_path / "control.sqlite3")
    server = ThreadingHTTPServer(("127.0.0.1", 0), db_service.DbRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def _status(url: str, login: str | None = None) -> int:
    headers = {}
    if login is not None:
        headers["Authorization"] = "Basic " + base64.b64encode(login.encode()).decode()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=5) as r:
            return int(r.status)
    except urllib.error.HTTPError as err:
        return err.code


@pytest.mark.parametrize(
    ("path", "login", "status"),
    [
        ("/healthz", None, 200),
        ("/items", None, 401),
        ("/dump", None, 401),
        ("/items", "app:app-secret", 200),
        ("/dump", "backup:backup-secret", 200),
        ("/dump", "app:app-secret", 401),
        ("/items", "backup:backup-secret", 401),
        ("/items", "app:wrong", 401),
        ("/items", "app:", 401),
        ("/items", "nobody:", 401),
        ("/items", "nobody:app-secret", 401),
    ],
)
def test_database_gives_data_only_to_a_known_login(
    db_url: str, path: str, login: str | None, status: int
) -> None:
    assert _status(db_url + path, login) == status


def test_account_without_a_secret_is_closed(db_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DB_APP_LOGIN")
    assert _status(f"{db_url}/items", "app:") == 401
    assert _status(f"{db_url}/items", "app:app-secret") == 401


def test_backup_works_with_the_saved_login_and_fails_without_it(
    db_url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    saved = tmp_path / "login"
    saved.write_text("backup:backup-secret\n", encoding="utf-8")
    monkeypatch.setenv("DB_URL", db_url)
    monkeypatch.setenv("BACKUP_DIR", str(tmp_path / "copies"))
    monkeypatch.setenv("DB_LOGIN_FILE", str(saved))
    assert backup_service.perform_backup_and_verify()["status"] == "ok"
    saved.unlink()
    with pytest.raises(RuntimeError, match="login_required"):
        backup_service.perform_backup_and_verify()


def test_application_reads_items_with_the_saved_login(
    db_url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    saved = tmp_path / "login"
    saved.write_text("app:app-secret\n", encoding="utf-8")
    monkeypatch.setenv("DB_URL", db_url)
    monkeypatch.setenv("DB_LOGIN_FILE", str(saved))
    server = ThreadingHTTPServer(("127.0.0.1", 0), app_service.AppRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/healthz"
        assert _status(url) == 200
        saved.write_text("app:wrong\n", encoding="utf-8")
        assert _status(url) == 503
    finally:
        server.shutdown()
        server.server_close()


def test_every_node_gets_only_its_own_private_key() -> None:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    for node in NODES:
        volumes = compose["services"][f"lab-{node}"]["volumes"]
        mounted = [v for v in volumes if v.startswith("./.lab-keys/")]
        assert sorted(mounted) == sorted(
            [f"./.lab-keys/{node}:/etc/lab-own-key:ro", "./.lab-keys/public:/etc/lab-keys-src:ro"]
        )
    for service in ("backend", "frontend"):
        assert ".lab-keys" not in str(compose["services"][service])


def test_keys_are_made_once_and_never_reach_git_or_images(tmp_path: Path) -> None:
    keys = tmp_path / "keys"

    def run() -> dict[str, bytes]:
        subprocess.run(
            ["bash", str(ROOT / "scripts/init_env.sh")],
            check=True,
            capture_output=True,
            env={**os.environ, "ENV_FILE": str(tmp_path / ".env"), "LAB_KEYS_DIR": str(keys)},
        )
        return {str(p.relative_to(keys)): p.read_bytes() for p in keys.rglob("*") if p.is_file()}

    first = run()
    assert set(first) == {
        *(f"public/{n}.pub" for n in NODES),
        *(f"{n}/id_ed25519{suffix}" for n in NODES for suffix in ("", ".pub")),
    }
    assert len({first[f"{n}/id_ed25519"] for n in NODES}) == 6
    assert all(first[f"public/{n}.pub"] == first[f"{n}/id_ed25519.pub"] for n in NODES)
    assert run() == first
    for ignore in (".gitignore", ".dockerignore"):
        rules = (ROOT / ignore).read_text(encoding="utf-8").splitlines()
        assert ".lab-keys" in {r.rstrip("/") for r in rules}, ignore
