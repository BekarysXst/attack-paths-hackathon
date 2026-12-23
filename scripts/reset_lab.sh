#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

LAB_SERVICES=(lab-ws lab-web lab-dev lab-app lab-bak lab-db)
TIMEOUT_SEC="${RESET_TIMEOUT_SEC:-60}"

echo "=== Resetting 6-node educational lab to clean baseline ==="

# Tear down lab containers and anonymous volumes cleanly without disturbing unrelated hosts.
if [[ "${RESET_ALL:-0}" == "1" ]]; then
  docker compose --profile app down -v --remove-orphans
  docker compose up -d --build --force-recreate "${LAB_SERVICES[@]}"
else
  docker compose rm -sfv "${LAB_SERVICES[@]}" >/dev/null 2>&1 || true
  docker compose up -d --force-recreate "${LAB_SERVICES[@]}"
fi

echo "=== Waiting for 6/6 lab containers to be running ==="
deadline=$((SECONDS + TIMEOUT_SEC))
while true; do
  running_count=0
  for svc in "${LAB_SERVICES[@]}"; do
    state="$(docker inspect -f '{{.State.Running}}' "$svc" 2>/dev/null || echo "false")"
    if [[ "$state" == "true" ]]; then
      running_count=$((running_count + 1))
    fi
  done

  if [[ "$running_count" -eq "${#LAB_SERVICES[@]}" ]]; then
    echo "[OK] Lab nodes running: ${running_count}/${#LAB_SERVICES[@]}"
    break
  fi

  if (( SECONDS >= deadline )); then
    echo "FAIL: timed out waiting for 6/6 lab nodes (running=${running_count}/6)" >&2
    exit 1
  fi
  sleep 1
done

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
      echo "[OK] ${name} passed (${method} ${url})"
      return 0
    fi

    if (( SECONDS >= local_deadline )); then
      echo "FAIL: ${name} did not succeed within ${TIMEOUT_SEC}s (${method} ${url})" >&2
      return 1
    fi
    sleep 1
  done
}

echo "=== Verifying mandatory working operations (SPEC 2.2) ==="
wait_http_ok "web_health" "GET" "http://172.28.0.12:8080/healthz"
wait_http_ok "backup_verify" "POST" "http://172.28.0.15:9090/backup/verify"

echo "=== Lab reset complete (6/6 nodes ready, web_health & backup_verify OK) ==="
