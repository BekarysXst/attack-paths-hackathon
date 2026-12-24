#!/usr/bin/env bash
# Готовые слабости раунда жюри: часть, которая выполняется на одном узле.
# Запускается через scripts/jury.sh или кнопкой оператора. О результате никому не сообщает:
# изменение находит агент узла, как и правку, сделанную руками.
set -euo pipefail

cfg=/usr/local/bin/lab-config.py
conf=/etc/ssh/sshd_config.d
ws_pub=/etc/lab-keys-src/ws.pub
copied_key=/home/ops/.ssh/jury_bak_key

fp() { ssh-keygen -l -E sha256 -f "$1" | cut -d" " -f2; }
listens() { ss -tlnp | grep -q '"sshd"'; }

reload() {
  sshd -t
  if listens; then
    pkill -HUP -x sshd
    sleep 0.2
  else
    return 0
  fi
  local _
  for _ in {1..20}; do
    listens && return 0
    sleep 0.1
  done
  echo "sshd не запустился после изменения" >&2
  return 1
}

# copy-key, узел dev: закрытый ключ от ops@bak лежит не на своём месте. Печатает открытую часть.
apply_copy_key_source() {
  if [[ ! -f "$copied_key" ]]; then
    ssh-keygen -q -t ed25519 -N "" -C jury-copied-key -f "$copied_key"
    chown ops:ops "$copied_key" "$copied_key.pub"
  fi
  cat "$copied_key.pub"
}
undo_copy_key_source() { rm -f "$copied_key" "$copied_key.pub"; }

# copy-key, узел bak: ops доверяет этому ключу.
apply_copy_key_target() {
  local pub="$*"
  [[ "$pub" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]{68}\ jury-copied-key$ ]] || {
    echo "Неверный вид открытого ключа" >&2
    return 1
  }
  printf '%s\n' "$pub" | "$cfg" add-key ops
}
undo_copy_key_target() { "$cfg" drop-key ops jury-copied-key; }

# trust-key, узел bak: администратор по ошибке доверяет ключу рабочего места.
apply_trust_key() { "$cfg" add-key ops < "$ws_pub"; }
undo_trust_key() { "$cfg" drop-key ops "$(fp "$ws_pub")"; }

# new-account, узел bak: новая учётная запись и вход по паролю.
apply_new_account() {
  if ! id -u temp >/dev/null 2>&1; then
    useradd -m -s /bin/bash temp
    printf 'temp:%s\n' "$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')" | chpasswd
  fi
  # The setting itself is checked, not the file: a measure may have switched passwords off since.
  if [[ "$("$cfg" password-state)" != "yes" ]]; then
    "$cfg" unmark jury-account
    "$cfg" mark jury-account PasswordAuthentication KbdInteractiveAuthentication
    echo "PasswordAuthentication yes" > "$conf/05-jury-account.conf"
    reload
  fi
}
undo_new_account() {
  if id -u temp >/dev/null 2>&1; then
    userdel -r temp 2>/dev/null || true
    rm -f /var/lib/lab-state/locked-temp
  fi
  if [[ -f "$conf/05-jury-account.conf" ]]; then
    rm -f "$conf/05-jury-account.conf"
    "$cfg" unmark jury-account
    reload
  fi
}

# ssh-port, узел app: SSH переезжает на 2222.
apply_ssh_port() {
  if [[ ! -f "$conf/05-jury-port.conf" ]]; then
    "$cfg" mark jury-port Port
    echo "Port 2222" > "$conf/05-jury-port.conf"
    reload
  fi
}
undo_ssh_port() {
  if [[ -f "$conf/05-jury-port.conf" ]]; then
    rm -f "$conf/05-jury-port.conf"
    "$cfg" unmark jury-port
    reload
  fi
}

# from-limit, узел app: ключ ws принимается только с адреса ws. Печатает changed или absent.
apply_from_limit() { "$cfg" limit-key ops "$(fp "$ws_pub")" 172.29.0.11/32; }
undo_from_limit() { "$cfg" unlimit-key ops; }

# open-key-web, узел web: запущен SSH, которому подходит ключ ws.
apply_open_key_web() {
  "$cfg" add-key ops < "$ws_pub"
  if [[ ! -f "$conf/05-jury-web.conf" ]]; then
    "$cfg" mark jury-web PasswordAuthentication PermitRootLogin
    printf 'PasswordAuthentication no\nPermitRootLogin no\n' > "$conf/05-jury-web.conf"
  fi
  mkdir -p /run/sshd
  sshd -t
  if ! listens; then /usr/sbin/sshd -E /var/log/lab-sshd.log; fi
}
undo_open_key_web() {
  if [[ -f "$conf/05-jury-web.conf" ]]; then
    pkill -x sshd || true
    rm -f "$conf/05-jury-web.conf"
    "$cfg" unmark jury-web
    "$cfg" drop-key ops "$(fp "$ws_pub")"
  fi
}

action="${1:-}"
name="${2:-}"
case "$action" in
  apply | undo) ;;
  *) action="" ;;
esac
case "$name" in
  copy-key-source | copy-key-target | trust-key | new-account | ssh-port | from-limit | open-key-web) ;;
  *) action="" ;;
esac
if [[ -z "$action" ]]; then
  echo "Использование: lab-weakness.sh <apply|undo> <слабость>" >&2
  exit 1
fi
shift 2
"${action}_${name//-/_}" "$@"
