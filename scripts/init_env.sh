#!/usr/bin/env bash
# Создаёт .env со случайными токенами узлов и кодом оператора, а также SSH-ключи узлов стенда.
# Готовые значения не меняет, недостающие добавляет. Значения на экран не выводит.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${ENV_FILE:-$ROOT_DIR/.env}"
KEYS_DIR="${LAB_KEYS_DIR:-$ROOT_DIR/.lab-keys}"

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
ensure LAB_DB_APP_LOGIN "$(random_hex)"
ensure LAB_DB_BACKUP_LOGIN "$(random_hex)"
ensure OPERATOR_CODE "$(random_code)"

if ((added > 0)); then
  echo "[OK] $ENV_FILE: добавлено значений — $added"
else
  echo "[OK] $ENV_FILE уже заполнен"
fi

# У каждого узла своя настоящая пара ключей. Закрытую половину получает только сам узел:
# compose подключает ему его папку. В Git и в образ ключи не попадают.
command -v ssh-keygen >/dev/null || {
  echo "Нужна программа ssh-keygen (пакет openssh)" >&2
  exit 1
}
new_keys=0
mkdir -p "$KEYS_DIR/public"
for node in ws web dev app bak db; do
  key="$KEYS_DIR/$node/id_ed25519"
  mkdir -p "$KEYS_DIR/$node"
  if [[ ! -s "$key" ]]; then
    rm -f "$key" "$key.pub"
    ssh-keygen -q -t ed25519 -N "" -C "key-$node@edu" -f "$key"
    new_keys=$((new_keys + 1))
  fi
  if [[ ! -s "$key.pub" ]]; then ssh-keygen -y -f "$key" > "$key.pub"; fi
  cp "$key.pub" "$KEYS_DIR/public/$node.pub"
done
if ((new_keys > 0)); then echo "[OK] $KEYS_DIR: создано пар ключей — $new_keys"; fi
