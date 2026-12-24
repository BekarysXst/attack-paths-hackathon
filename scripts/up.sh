#!/usr/bin/env bash
# Полный запуск: секреты, сборка, стенд, приложение и экран.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
# shellcheck source=scripts/lab_lib.sh
source scripts/lab_lib.sh

TIMEOUT_SEC="${UP_TIMEOUT_SEC:-120}"

./scripts/init_env.sh
# Six nodes share one image: building it once avoids a race between parallel builds of one tag.
docker compose build lab-ws backend frontend
started="$(now_epoch)"
docker compose up -d

wait_backend "$TIMEOUT_SEC"
wait_fresh_nodes "$started" "$TIMEOUT_SEC"
wait_frontend "$TIMEOUT_SEC"
wait_settled "$TIMEOUT_SEC"

echo
echo "Готово. Откройте http://localhost:5173"
if grep -qix 'OPERATOR_OPEN=true' .env; then
  echo "Роль «Оператор» открыта без кода: стендом может управлять каждый, кто откроет экран"
else
  echo "Код оператора: $(sed -n 's/^OPERATOR_CODE=//p' .env)"
fi
