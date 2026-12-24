#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# shellcheck source=scripts/lab_lib.sh
source scripts/lab_lib.sh
TIMEOUT_SEC="${RESET_TIMEOUT_SEC:-60}"

echo "=== Сброс стенда к исходному состоянию ==="
bash ./scripts/init_env.sh

# Everything a jury or a measure changes lives in the containers' writable layer and network
# attachments, so recreating the six nodes brings back the exact baseline.
if [[ "${RESET_ALL:-0}" == "1" ]]; then
  docker compose down -v --remove-orphans -t 2
  started="$(now_epoch)"
  docker compose up -d
else
  started="$(now_epoch)"
  docker compose up -d --no-deps --force-recreate -V -t 2 "${LAB_SERVICES[@]}"
  # Recreated only when their settings changed, for example after new tokens in .env.
  docker compose up -d --no-deps backend frontend
fi

wait_backend "$TIMEOUT_SEC"

wait_http_ok() {
  local name="$1"
  local method="$2"
  local url="$3"
  local local_deadline=$((SECONDS + TIMEOUT_SEC))

  while true; do
    if docker exec -i lab-ws python3 - "$method" "$url" >/dev/null 2>&1 <<'PY'
import json
import sys
import urllib.request

method, url = sys.argv[1], sys.argv[2]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
req = urllib.request.Request(url, method=method, headers={"Accept": "application/json"})
with opener.open(req, timeout=5) as resp:
    if resp.status != 200:
        sys.exit(1)
    data = json.loads(resp.read().decode("utf-8"))
    if data.get("status") != "ok":
        sys.exit(1)
PY
    then
      echo "[OK] ${name} работает"
      return 0
    fi

    if (( SECONDS >= local_deadline )); then
      echo "Ошибка: ${name} не заработала за ${TIMEOUT_SEC} с (${method} ${url})" >&2
      return 1
    fi
    sleep 1
  done
}

echo "=== Проверка обязательных рабочих операций (SPEC 2.2) ==="
wait_http_ok "web_health" "GET" "http://172.28.0.12:8080/healthz"
wait_http_ok "backup_verify" "POST" "http://172.28.0.15:9090/backup/verify"
wait_fresh_nodes "$started" "$TIMEOUT_SEC"
wait_settled "$TIMEOUT_SEC"

echo "=== Стенд в исходном состоянии: 6 из 6 узлов, рабочие операции выполняются (${SECONDS} с) ==="
if [[ "${RESET_ALL:-0}" != "1" ]]; then
  echo "Ручные факты и история проверок сохранены. Удалить и их: RESET_ALL=1 ./scripts/reset_lab.sh"
fi
