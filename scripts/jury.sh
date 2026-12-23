#!/usr/bin/env bash
# Готовые слабости для живого раунда. Повторяют ручные действия жюри на узлах стенда.
# Приложение этот файл не вызывает и о его работе не знает: изменение находят агенты.
set -euo pipefail

LAB_PREFIX="${LAB_PREFIX:-lab-}"
WEAKNESSES=(copy-key trust-key new-account ssh-port from-limit open-key-web)

usage() {
  cat <<'EOT'
Использование:
  scripts/jury.sh list             Список слабостей
  scripts/jury.sh <слабость>       Внести слабость
  scripts/jury.sh undo <слабость>  Убрать одну слабость
  scripts/jury.sh undo all         Убрать все слабости
EOT
}

# on NODE ARGS...: выполняет скрипт из stdin внутри контейнера узла.
on() {
  local node="$1"
  shift
  docker exec -i "${LAB_PREFIX}${node}" bash -s -- "$@"
}

NODE_LIB='
set -euo pipefail
cfg=/usr/local/bin/lab-config.py
conf=/etc/ssh/sshd_config.d
fp() { ssh-keygen -l -E sha256 -f "$1" | cut -d" " -f2; }
listens() { ss -tlnp | grep -q "\"sshd\""; }
reload() {
  sshd -t
  if listens; then pkill -HUP -x sshd; sleep 0.2; else return 0; fi
  for _ in $(seq 20); do listens && return 0; sleep 0.1; done
  echo "sshd не запустился после изменения" >&2
  return 1
}
'

run_on() {
  local node="$1" script="$2"
  printf '%s\n%s\n' "$NODE_LIB" "$script" | on "$node"
}

# --- copy-key: ключ от root@db лежит на dev; сети от dev до db нет.

apply_copy_key() {
  local pub
  pub="$(run_on dev '
key=/home/ops/.ssh/jury_db_key
if [[ ! -f "$key" ]]; then
  ssh-keygen -q -t ed25519 -N "" -C jury-copied-key -f "$key"
  chown ops:ops "$key" "$key.pub"
fi
cat "$key.pub"')"
  printf '%s\n' "$pub" | docker exec -i "${LAB_PREFIX}db" /usr/local/bin/lab-config.py add-key root
  echo "На dev скопирован закрытый ключ, которому доверяет root на db: система должна показать путь, где ключ берут на dev и применяют с app или bak."
}

undo_copy_key() {
  run_on db '"$cfg" drop-key root jury-copied-key'
  run_on dev 'rm -f /home/ops/.ssh/jury_db_key /home/ops/.ssh/jury_db_key.pub'
}

# --- trust-key: администратор db по ошибке доверяет ключу рабочего места.

apply_trust_key() {
  run_on db '"$cfg" add-key root < /etc/lab-keys-src/ws.pub'
  echo "Ключ рабочего места ws добавлен root на db: система должна показать более короткий вход на db с app или bak этим ключом."
}

undo_trust_key() {
  run_on db '"$cfg" drop-key root "$(fp /etc/lab-keys-src/ws.pub)"'
}

# --- new-account: новая учётная запись и вход по паролю на app.

apply_new_account() {
  run_on app '
if ! id -u temp >/dev/null 2>&1; then
  useradd -m -s /bin/bash temp
  printf "temp:%s\n" "$(od -An -N24 -tx1 /dev/urandom | tr -d " \n")" | chpasswd
fi
if [[ ! -f "$conf/05-jury-account.conf" ]]; then
  "$cfg" mark jury-account PasswordAuthentication KbdInteractiveAuthentication
  echo "PasswordAuthentication yes" > "$conf/05-jury-account.conf"
  reload
fi'
  echo "На app создана учётная запись temp и включён вход по паролю: система должна показать новую запись и открытый вход по паролю, а путь появится после ручного факта «Совпадение паролей» с учётной записью temp на app."
}

undo_new_account() {
  run_on app '
if id -u temp >/dev/null 2>&1; then
  userdel -r temp 2>/dev/null || true
  rm -f /var/lib/lab-state/locked-temp
fi
if [[ -f "$conf/05-jury-account.conf" ]]; then
  rm -f "$conf/05-jury-account.conf"
  "$cfg" unmark jury-account
  reload
fi'
}

# --- ssh-port: SSH на app переезжает на 2222.

apply_ssh_port() {
  run_on app '
if [[ ! -f "$conf/05-jury-port.conf" ]]; then
  "$cfg" mark jury-port Port
  echo "Port 2222" > "$conf/05-jury-port.conf"
  reload
fi'
  echo "SSH на app перенесён на порт 2222: пути через SSH на app должны остаться и показать порт 2222."
}

undo_ssh_port() {
  run_on app '
if [[ -f "$conf/05-jury-port.conf" ]]; then
  rm -f "$conf/05-jury-port.conf"
  "$cfg" unmark jury-port
  reload
fi'
}

# --- from-limit: доверие к ключу ws на app ограничено адресом ws.

apply_from_limit() {
  local state
  state="$(run_on app '"$cfg" limit-key ops "$(fp /etc/lab-keys-src/ws.pub)" 172.29.0.11/32')"
  if [[ "$state" != "changed" ]]; then
    echo "Ключа ws на app нет (отозван мерой), ограничивать нечего: система не должна показать изменений."
    return 0
  fi
  echo "Ключ ws на app принимается только с адреса 172.29.0.11: прямой вход ws -> app должен остаться, а применение этого ключа с других узлов система показывать не должна."
}

undo_from_limit() { run_on app '"$cfg" unlimit-key ops'; }

# --- open-key-web: на web запущен SSH, которому подходит ключ ws.

apply_open_key_web() {
  run_on web '
"$cfg" add-key ops < /etc/lab-keys-src/ws.pub
if [[ ! -f "$conf/05-jury-web.conf" ]]; then
  "$cfg" mark jury-web PasswordAuthentication PermitRootLogin
  printf "PasswordAuthentication no\nPermitRootLogin no\n" > "$conf/05-jury-web.conf"
fi
mkdir -p /run/sshd
sshd -t
if ! listens; then /usr/sbin/sshd; fi'
  echo "На web запущен SSH с доверием к ключу ws: система должна показать новую службу, новый ключ и подтверждённый вход ws -> web без имитации уязвимости."
}

undo_open_key_web() {
  run_on web '
if [[ -f "$conf/05-jury-web.conf" ]]; then
  pkill -x sshd || true
  rm -f "$conf/05-jury-web.conf"
  "$cfg" unmark jury-web
  "$cfg" drop-key ops "$(fp /etc/lab-keys-src/ws.pub)"
fi'
}

list_weaknesses() {
  cat <<'EOT'
copy-key      Закрытый ключ от root@db скопирован на dev
trust-key     Ключ ws добавлен root на db
new-account   Новая учётная запись temp и вход по паролю на app
ssh-port      SSH на app перенесён на порт 2222
from-limit    Ключ ws на app принимается только с адреса ws
open-key-web  На web запущен SSH с доверием к ключу ws
EOT
}

known() {
  local item
  for item in "${WEAKNESSES[@]}"; do [[ "$item" == "$1" ]] && return 0; done
  echo "Неизвестная слабость: $1" >&2
  usage >&2
  return 1
}

main() {
  case "${1:-}" in
    list) list_weaknesses ;;
    "" | -h | --help | help) usage ;;
    undo)
      local target="${2:-}" item
      if [[ "$target" == "all" ]]; then
        for item in "${WEAKNESSES[@]}"; do "undo_${item//-/_}"; done
        echo "Все слабости убраны: система должна вернуться к состоянию до изменений жюри."
        return 0
      fi
      known "$target"
      "undo_${target//-/_}"
      echo "Слабость $target убрана: связанные с ней изменения должны исчезнуть с экрана."
      ;;
    *)
      known "$1"
      "apply_${1//-/_}"
      ;;
  esac
}

main "$@"
