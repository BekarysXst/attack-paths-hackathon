#!/usr/bin/env bash
# Создаёт .env со случайными токенами узлов и кодом оператора.
# Готовые значения не меняет, недостающие добавляет. Значения на экран не выводит.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${ENV_FILE:-$ROOT_DIR/.env}"

random_hex() { od -An -N24 -tx1 /dev/urandom | tr -d ' \n'; }
random_code() { printf '%06d' $(($(od -An -N4 -tu4 /dev/urandom) % 1000000)); }

umask 077
touch "$ENV_FILE"
chmod 600 "$ENV_FILE"

added=0
ensure() {
  local name="$1" value="$2" tmp
  if grep -qE "^${name}=.+" "$ENV_FILE"; then
    return 0
  fi
  tmp="$(mktemp "${ENV_FILE}.XXXXXX")"
  # awk завершает последнюю строку переводом строки, даже если его не было.
  awk -v prefix="${name}=" 'index($0, prefix) != 1' "$ENV_FILE" > "$tmp"
  printf '%s=%s\n' "$name" "$value" >> "$tmp"
  mv "$tmp" "$ENV_FILE"
  added=$((added + 1))
}

for node in WS WEB DEV APP BAK DB; do
  ensure "AGENT_TOKEN_${node}" "$(random_hex)"
done
ensure LAB_OPS_LOGIN "$(random_hex)"
ensure OPERATOR_CODE "$(random_code)"

if ((added > 0)); then
  echo "[OK] $ENV_FILE: добавлено значений — $added"
else
  echo "[OK] $ENV_FILE уже заполнен"
fi
