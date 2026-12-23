#!/usr/bin/env bash
# Общие функции up.sh и reset_lab.sh. Файл подключается через source.

LAB_SERVICES=(lab-ws lab-web lab-dev lab-app lab-bak lab-db)

now_epoch() { date +%s; }

# wait_fresh_nodes SINCE_EPOCH TIMEOUT_SEC: ждёт отчётов всех узлов, снятых не раньше SINCE_EPOCH.
wait_fresh_nodes() {
  docker exec -i attack-paths-backend python - "$1" "$2" <<'PY'
import json
import sys
import time
import urllib.request
from datetime import datetime

since, deadline = float(sys.argv[1]), time.monotonic() + float(sys.argv[2])
missing: list[str] = ["нет ответа приложения"]
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen("http://127.0.0.1:8000/api/v1/lab", timeout=3) as resp:
            live = json.load(resp).get("live")
    except (OSError, ValueError):
        time.sleep(0.5)
        continue
    if live is None:
        print("[!] Приложение не сообщает свежесть узлов, ожидание пропущено")
        sys.exit(0)
    fresh = [
        item["node_id"]
        for item in live["node_coverage"]
        if item["status"] == "fresh"
        and item["last_report_at"]
        and datetime.fromisoformat(item["last_report_at"]).timestamp() >= since
    ]
    expected = live["expected_nodes_count"]
    if len(fresh) >= expected:
        print(f"[OK] Свежие отчёты: {len(fresh)} из {expected}")
        sys.exit(0)
    missing = [i["node_id"] for i in live["node_coverage"] if i["node_id"] not in fresh]
    time.sleep(0.5)
print(f"Нет свежих отчётов: {', '.join(missing)}", file=sys.stderr)
sys.exit(1)
PY
}

# wait_backend TIMEOUT_SEC
wait_backend() {
  local deadline=$((SECONDS + $1))
  until docker exec attack-paths-backend python -c \
    'import urllib.request; urllib.request.urlopen("http://127.0.0.1:8000/api/v1/lab", timeout=3)' \
    >/dev/null 2>&1; do
    if ((SECONDS >= deadline)); then
      echo "Приложение не ответило за $1 с. Журнал: docker logs attack-paths-backend" >&2
      return 1
    fi
    sleep 0.5
  done
  echo "[OK] Приложение отвечает"
}

# wait_frontend TIMEOUT_SEC: проверяет страницу и проксирование /api изнутри контейнера.
wait_frontend() {
  local deadline=$((SECONDS + $1))
  until docker exec attack-paths-frontend wget -q -O /dev/null http://127.0.0.1/ 2>/dev/null &&
    docker exec attack-paths-frontend wget -q -O /dev/null http://127.0.0.1/api/v1/lab 2>/dev/null; do
    if ((SECONDS >= deadline)); then
      echo "Экран не ответил за $1 с. Журнал: docker logs attack-paths-frontend" >&2
      return 1
    fi
    sleep 0.5
  done
  echo "[OK] Экран отвечает"
}

# wait_settled TIMEOUT_SEC: первые отчёты после запуска сняты, пока соседи ещё поднимались.
# Ждёт следующего отчёта каждого узла и готовой проверки по этим данным.
wait_settled() {
  docker exec -i attack-paths-backend python - "$1" <<'PY'
import json
import sys
import time
import urllib.request
from datetime import datetime

since, deadline = time.time(), time.monotonic() + float(sys.argv[1])
calm = 0
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen("http://127.0.0.1:8000/api/v1/lab", timeout=3) as resp:
            live = json.load(resp).get("live") or {}
    except (OSError, ValueError):
        live = {}
    reports = [item["last_report_at"] for item in live.get("node_coverage", [])]
    renewed = bool(reports) and all(
        at and datetime.fromisoformat(at).timestamp() >= since for at in reports
    )
    calm = calm + 1 if renewed and live["changed_since_snapshot"] is False else 0
    if calm >= 4:
        print("[OK] Проверка на экране соответствует стенду")
        sys.exit(0)
    time.sleep(0.5)
print("[!] Стенд работает, но проверка ещё не обновилась. Подождите или нажмите «Проверить сейчас»")
PY
}
