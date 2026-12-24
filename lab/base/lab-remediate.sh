#!/usr/bin/env bash
set -euo pipefail

# Remediation & rollback commands of one node, started by the operator: by hand via `docker exec`
# or with a button (then the node agent runs them from its own allowlist).
# Nothing here starts without a person (SPEC 6, AUTO_REMEDIATE=false).

LAB_CONFIG="/usr/local/bin/lab-config.py"
LAB_KEYS_DIR="/etc/lab-keys"
LAB_KEYS_SRC_DIR="/etc/lab-keys-src"
BACKUP_DIR="/etc/lab-keys/backups"
STATE_DIR="/var/lib/lab-state"

mkdir -p "$BACKUP_DIR" "$STATE_DIR"

usage() {
  cat >&2 <<'EOF'
Использование: lab-remediate.sh <команда> [аргументы]

Общие меры и их откат (любой узел):
  revoke-key <user> <SHA256:…>    Отозвать доверие к публичному ключу
  restore-key <user> <SHA256:…>   Вернуть отозванный ключ
  disable-ssh-password-auth       Запретить вход в SSH по паролю
  enable-ssh-password-auth        Вернуть вход в SSH по паролю
  lock-account <user>             Закрыть вход учётной записи
  unlock-account <user>           Вернуть вход учётной записи
  restrict-ssh <user|core>        Не принимать SSH из указанной сети
  restore-ssh <user|core>         Снова принимать SSH из указанной сети
  plant-decoy                     Положить ключ-приманку: он никуда не пускает
  remove-decoy                    Убрать ключ-приманку

Меры базового каталога:
  restrict-ssh-user, restore-ssh-user            SSH из сети user
  revoke-bak-root-key, restore-bak-root-key      Ключ bak у root
  revoke-ws-key, restore-ws-key                  Ключ ws
  patch-sim-web-01, restore-sim-web-01           Имитация SIM-WEB-01 на web
  remove-web-app-cred, restore-web-app-cred      Отладочный доступ web -> app:22
  restore-db-access                              Вернуть доступ к db:5432 и SSH
  restore-core-access                            Вернуть доступ узла в сеть core
EOF
}

say() { echo "[lab-remediate] $*"; }

die() {
  echo "[lab-remediate] $*" >&2
  exit 1
}

require_user() {
  [[ "$1" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "Недопустимое имя учётной записи"
  getent passwd "$1" >/dev/null || die "Учётной записи $1 нет на узле"
}

require_fingerprint() {
  [[ "$1" =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]] || die "Отпечаток должен иметь вид SHA256:… (43 символа)"
}

require_network() {
  [[ "$1" =~ ^(user|core)$ ]] || die "Сеть должна быть user или core"
}

sshd_listens() { ss -tlnp | grep -q '"sshd"'; }

# Apply sshd settings to the running daemon. A stopped daemon is started only on `start`:
# a protective measure must not open a new service.
reload_sshd() {
  sshd -t || die "Ошибка в настройках sshd, служба оставлена в прежнем состоянии"
  if sshd_listens; then
    pkill -HUP -x sshd || true
    sleep 0.2
  elif [[ "${1:-}" == "start" ]]; then
    /usr/sbin/sshd -E /var/log/lab-sshd.log
  else
    say "sshd не запущен: настройка вступит в силу при запуске"
    return 0
  fi
  local _
  for _ in {1..20}; do
    sshd_listens && return 0
    sleep 0.1
  done
  die "sshd не слушает порт после применения настроек"
}

revoke_key_from_file() {
  local auth_file="$1"
  local owner="$2"
  local backup_file="$3"
  local pub_hint_pattern="$4"
  local pub_key_file="$5"

  if [[ ! -f "$auth_file" ]]; then
    echo "[lab-remediate] Файла $auth_file нет, отзывать нечего"
    return 0
  fi

  python3 - "$auth_file" "$backup_file" "$pub_hint_pattern" "$pub_key_file" <<'PY'
import re, sys
from pathlib import Path

auth_path = Path(sys.argv[1])
backup_path = Path(sys.argv[2])
hint_re = re.compile(sys.argv[3], re.IGNORECASE)
pub_file = Path(sys.argv[4])

key_blobs: set[str] = set()
if pub_file.is_file():
    for line in pub_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        parts = line.strip().split()
        for idx, tok in enumerate(parts):
            if tok.startswith(("ssh-", "ecdsa-sha2-", "sk-")) and idx + 1 < len(parts):
                key_blobs.add(parts[idx + 1])
                break

orig_lines = auth_path.read_text(encoding="utf-8", errors="ignore").splitlines()
kept: list[str] = []
removed: list[str] = []

for line in orig_lines:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        kept.append(line)
        continue
    matched_blob = any(blob in stripped for blob in key_blobs)
    matched_hint = bool(hint_re.search(stripped))
    if matched_blob or matched_hint:
        removed.append(line)
    else:
        kept.append(line)

if removed:
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    existing = []
    if backup_path.is_file():
        existing = backup_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    merged = existing + [r for r in removed if r not in existing]
    backup_path.write_text("\n".join(merged) + "\n", encoding="utf-8")
    auth_path.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
    print(f"[lab-remediate] Отозвано ключей: {len(removed)} ({auth_path})")
else:
    print(f"[lab-remediate] Ключа нет в {auth_path}: уже отозван")
PY

  chown "$owner" "$auth_file"
  chmod 600 "$auth_file"
}

restore_key_to_file() {
  local auth_file="$1"
  local owner="$2"
  local backup_file="$3"
  local fallback_pub="$4"

  mkdir -p "$(dirname "$auth_file")"
  chown "$owner" "$(dirname "$auth_file")"
  chmod 700 "$(dirname "$auth_file")"
  touch "$auth_file"

  local source_file=""
  if [[ -s "$backup_file" ]]; then
    source_file="$backup_file"
  elif [[ -s "$fallback_pub" ]]; then
    source_file="$fallback_pub"
  fi

  if [[ -z "$source_file" ]]; then
    echo "[lab-remediate] Нет ни резервной копии, ни публичного ключа для $auth_file" >&2
    return 1
  fi

  python3 - "$auth_file" "$source_file" <<'PY'
import sys
from pathlib import Path

auth_path = Path(sys.argv[1])
src_path = Path(sys.argv[2])

existing = auth_path.read_text(encoding="utf-8", errors="ignore").splitlines()
to_restore = [
    line for line in src_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    if line.strip() and not line.strip().startswith("#")
]

added = 0
for line in to_restore:
    if line not in existing:
        existing.append(line)
        added += 1

auth_path.write_text("\n".join(existing) + ("\n" if existing else ""), encoding="utf-8")
print(f"[lab-remediate] Возвращено ключей: {added} ({auth_path})")
PY

  chown "$owner" "$auth_file"
  chmod 600 "$auth_file"
  # A stale backup would bring back outdated lines on the next restore.
  rm -f "$backup_file"
}

# A second sshd with its own settings ignores the drop-ins: it is stopped, the main one stays.
stop_extra_sshd() {
  local count
  count="$("$LAB_CONFIG" stop-extra "$1")"
  if [[ "$count" != "0" ]]; then
    sleep 0.3
    say "Остановлено отдельных sshd: $count. Откат этой меры запустит их снова"
  fi
}

cmd_restrict_ssh() {
  require_network "$1"
  "$LAB_CONFIG" restrict-listen "$1"
  reload_sshd
  stop_extra_sshd "$1"
  if [[ "$("$LAB_CONFIG" ssh-open-in "$1")" == "yes" ]]; then
    die "SSH всё ещё доступен из сети $1: запущен отдельный sshd со своими настройками, остановите его вручную"
  fi
  say "SSH больше не принимает подключения из сети $1"
}

cmd_restore_ssh() {
  require_network "$1"
  "$LAB_CONFIG" restore-listen "$1"
  reload_sshd
  "$LAB_CONFIG" start-extra "$1" >/dev/null
  say "SSH снова принимает подключения из сети $1"
}

cmd_disable_ssh_password_auth() {
  "$LAB_CONFIG" disable-password
  reload_sshd
  stop_extra_sshd password
  if [[ "$("$LAB_CONFIG" password-state)" == "yes" ]]; then
    die "Пароль всё ещё принимается: sshd запущен с параметром, который важнее файла настроек. Перезапустите его без этого параметра"
  fi
  say "Вход в SSH по паролю запрещён"
}

cmd_enable_ssh_password_auth() {
  "$LAB_CONFIG" enable-password
  reload_sshd
  "$LAB_CONFIG" start-extra password >/dev/null
  if [[ "$("$LAB_CONFIG" password-state)" == "yes" ]]; then
    say "Вход в SSH по паролю разрешён"
  else
    say "Прежние настройки возвращены: вход по паролю был запрещён и до меры"
  fi
}

cmd_revoke_key() {
  require_user "$1"
  require_fingerprint "$2"
  "$LAB_CONFIG" revoke-key "$1" "$2"
}

cmd_restore_key() {
  require_user "$1"
  require_fingerprint "$2"
  "$LAB_CONFIG" restore-key "$1" "$2"
}

# Password state comes from `passwd -S` only; hashes are never read.
password_enabled() { [[ "$(passwd -S "$1" | awk '{print $2}')" == "P" ]]; }

cmd_lock_account() {
  local user="$1" state="$STATE_DIR/locked-$1"
  require_user "$user"
  [[ "$(id -u "$user")" != "0" ]] || die "root не блокируется: отзовите ключ или запретите вход по паролю"
  local shell expires had_password=no
  shell="$(getent passwd "$user" | cut -d: -f7)"
  if [[ -f "$state" && "$shell" == /usr/sbin/nologin ]]; then
    say "Вход учётной записи $user уже закрыт"
    return 0
  fi
  expires="$(LC_ALL=C chage -l -i "$user" | awk -F': *' '/^Account expires/ {print $2}')"
  if password_enabled "$user"; then had_password=yes; fi
  printf '%s\n%s\n%s\n' "$shell" "${expires/never/}" "$had_password" > "$state"
  # Expiry and shell also close key-based login, which a locked password alone does not.
  usermod -s /usr/sbin/nologin -e 1 "$user"
  if [[ "$had_password" == yes ]]; then usermod -L "$user"; fi
  say "Вход учётной записи $user закрыт (пароль и ключи)"
}

cmd_unlock_account() {
  local user="$1" state="$STATE_DIR/locked-$1"
  if [[ "$user" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] && ! getent passwd "$user" >/dev/null; then
    say "Учётной записи $user больше нет, возвращать нечего"
    return 0
  fi
  require_user "$user"
  if [[ ! -f "$state" ]]; then
    say "Учётная запись $user не блокировалась этой командой"
    return 0
  fi
  local saved
  mapfile -t saved < "$state"
  usermod -s "${saved[0]}" -e "${saved[1]}" "$user"
  if [[ "${saved[2]}" == yes ]]; then usermod -U "$user"; fi
  rm -f "$state"
  say "Вход учётной записи $user возвращён"
}

# The decoy is a real key pair that no node trusts. The root-only mark tells the agent which key it
# is; for anyone who got in as ops it looks like the most valuable file on the node.
DECOY_KEY="/home/ops/.ssh/id_ed25519_db_admin"
DECOY_MARK="$LAB_KEYS_DIR/decoys/db_admin.pub"

cmd_plant_decoy() {
  if [[ -f "$DECOY_KEY" && -f "$DECOY_MARK" ]]; then
    say "Ключ-приманка уже лежит на узле"
    return 0
  fi
  [[ ! -e "$DECOY_KEY" ]] || die "Файл $DECOY_KEY уже есть и создан не этой командой"
  install -d -m 0700 "$LAB_KEYS_DIR/decoys"
  install -d -o ops -g ops -m 0700 /home/ops/.ssh
  local tmp
  tmp="$(mktemp -d)"
  ssh-keygen -q -t ed25519 -N "" -C "db-admin@edu" -f "$tmp/key"
  # The mark comes first: the agent must never see the key as an ordinary one.
  install -m 0600 "$tmp/key.pub" "$DECOY_MARK"
  install -o ops -g ops -m 0644 "$tmp/key.pub" "$DECOY_KEY.pub"
  install -o ops -g ops -m 0600 "$tmp/key" "$DECOY_KEY"
  rm -rf "$tmp"
  say "Ключ-приманка положен. Ему не доверяет ни один узел"
}

cmd_remove_decoy() {
  if [[ ! -f "$DECOY_MARK" ]]; then
    say "Ключа-приманки на узле нет"
    return 0
  fi
  rm -f "$DECOY_KEY" "$DECOY_KEY.pub" "$DECOY_MARK"
  say "Ключ-приманка убран"
}

cmd_revoke_bak_root_key() {
  local pub_file="$LAB_KEYS_SRC_DIR/bak.pub"
  [[ -f "$pub_file" ]] || pub_file="$LAB_KEYS_DIR/bak-root.pub"
  revoke_key_from_file \
    "/root/.ssh/authorized_keys" \
    "root:root" \
    "$BACKUP_DIR/root-bak.authorized_keys" \
    '(^|\s|@|-)(bak|bak-root)(\s|$|-|@)' \
    "$pub_file"
}

cmd_restore_bak_root_key() {
  local pub_file="$LAB_KEYS_SRC_DIR/bak.pub"
  [[ -f "$pub_file" ]] || pub_file="$LAB_KEYS_DIR/bak-root.pub"
  restore_key_to_file \
    "/root/.ssh/authorized_keys" \
    "root:root" \
    "$BACKUP_DIR/root-bak.authorized_keys" \
    "$pub_file"
}

cmd_revoke_ws_key() {
  local pub_file="$LAB_KEYS_SRC_DIR/ws.pub"
  [[ -f "$pub_file" ]] || pub_file="$LAB_KEYS_DIR/ws.pub"
  revoke_key_from_file \
    "/home/ops/.ssh/authorized_keys" \
    "ops:ops" \
    "$BACKUP_DIR/ops-ws.authorized_keys" \
    '(^|\s|@|-)ws(\s|$|-|@)' \
    "$pub_file"
  if [[ -f /root/.ssh/authorized_keys ]]; then
    revoke_key_from_file \
      "/root/.ssh/authorized_keys" \
      "root:root" \
      "$BACKUP_DIR/root-ws.authorized_keys" \
      '(^|\s|@|-)ws(\s|$|-|@)' \
      "$pub_file"
  fi
}

cmd_restore_ws_key() {
  local pub_file="$LAB_KEYS_SRC_DIR/ws.pub"
  [[ -f "$pub_file" ]] || pub_file="$LAB_KEYS_DIR/ws.pub"
  restore_key_to_file \
    "/home/ops/.ssh/authorized_keys" \
    "ops:ops" \
    "$BACKUP_DIR/ops-ws.authorized_keys" \
    "$pub_file"
  if [[ -s "$BACKUP_DIR/root-ws.authorized_keys" ]]; then
    restore_key_to_file \
      "/root/.ssh/authorized_keys" \
      "root:root" \
      "$BACKUP_DIR/root-ws.authorized_keys" \
      "$pub_file"
  fi
}

cmd_patch_sim_web_01() {
  printf "patched\n" > "$STATE_DIR/sim-web-01.patched"
  printf "false\n" > "$STATE_DIR/sim-web-01.enabled"
  echo "[lab-remediate] Имитация SIM-WEB-01 отключена"
}

cmd_restore_sim_web_01() {
  rm -f "$STATE_DIR/sim-web-01.patched"
  printf "true\n" > "$STATE_DIR/sim-web-01.enabled"
  echo "[lab-remediate] Имитация SIM-WEB-01 возвращена"
}

cmd_remove_web_app_cred() {
  printf "removed\n" > "$STATE_DIR/cred-web-app-ssh.removed"
  for candidate in /home/ops/.ssh/web_app_debug /home/ops/.ssh/web_app_debug.pub "$STATE_DIR/cred-web-app-ssh.json"; do
    if [[ -f "$candidate" ]]; then
      cp -f "$candidate" "$BACKUP_DIR/$(basename "$candidate").bak"
      rm -f "$candidate"
    fi
  done
  echo "[lab-remediate] Отладочный доступ web -> app:22 удалён"
}

cmd_restore_web_app_cred() {
  rm -f "$STATE_DIR/cred-web-app-ssh.removed"
  if [[ -f "$BACKUP_DIR/web_app_debug.bak" ]]; then
    cp -f "$BACKUP_DIR/web_app_debug.bak" /home/ops/.ssh/web_app_debug
    chown ops:ops /home/ops/.ssh/web_app_debug
    chmod 600 /home/ops/.ssh/web_app_debug
  fi
  if [[ -f "$BACKUP_DIR/web_app_debug.pub.bak" ]]; then
    cp -f "$BACKUP_DIR/web_app_debug.pub.bak" /home/ops/.ssh/web_app_debug.pub
    chown ops:ops /home/ops/.ssh/web_app_debug.pub
    chmod 644 /home/ops/.ssh/web_app_debug.pub
  fi
  if [[ -f "$BACKUP_DIR/cred-web-app-ssh.json.bak" ]]; then
    cp -f "$BACKUP_DIR/cred-web-app-ssh.json.bak" "$STATE_DIR/cred-web-app-ssh.json"
  fi
  echo "[lab-remediate] Отладочный доступ web -> app:22 возвращён"
}

cmd_restore_db_access() {
  rm -f "$STATE_DIR/db-access-blocked"
  "$LAB_CONFIG" restore-listen-all
  reload_sshd start
  if command -v iptables >/dev/null 2>&1; then
    iptables -D INPUT -p tcp --dport 5432 -j DROP 2>/dev/null || true
    iptables -D INPUT -p tcp --dport 22 -j DROP 2>/dev/null || true
  fi
  if [[ -f /etc/lab-node/service.sh ]] && ! ss -tln | grep -q ':5432\b'; then
    bash /etc/lab-node/service.sh &
  fi
  echo "[lab-remediate] Доступ к db:5432 и SSH возвращён"
}

cmd_restore_core_access() {
  rm -f "$STATE_DIR/core-blocked"
  if command -v iptables >/dev/null 2>&1; then
    iptables -D OUTPUT -d 172.30.0.0/24 -j DROP 2>/dev/null || true
    iptables -D INPUT -s 172.30.0.0/24 -j DROP 2>/dev/null || true
  fi
  local iface
  for iface in $(ip -o link show | awk -F': ' '{print $2}' | cut -d@ -f1); do
    if [[ "$iface" != "lo" ]]; then
      ip link set "$iface" up 2>/dev/null || true
    fi
  done
  echo "[lab-remediate] Доступ в сеть core возвращён"
}

main() {
  local command="${1:-}"
  [[ $# -eq 0 ]] || shift
  local expected=0
  case "$command" in
    revoke-key | restore-key) expected=2 ;;
    lock-account | unlock-account | restrict-ssh | restore-ssh) expected=1 ;;
  esac
  if [[ -z "$command" || $# -ne $expected ]]; then
    usage
    exit 1
  fi

  case "$command" in
    revoke-key) cmd_revoke_key "$1" "$2" ;;
    restore-key) cmd_restore_key "$1" "$2" ;;
    lock-account) cmd_lock_account "$1" ;;
    unlock-account) cmd_unlock_account "$1" ;;
    restrict-ssh) cmd_restrict_ssh "$1" ;;
    restore-ssh) cmd_restore_ssh "$1" ;;
    plant-decoy) cmd_plant_decoy ;;
    remove-decoy) cmd_remove_decoy ;;
    restrict-ssh-user) cmd_restrict_ssh user ;;
    restore-ssh-user) cmd_restore_ssh user ;;
    revoke-bak-root-key) cmd_revoke_bak_root_key ;;
    restore-bak-root-key) cmd_restore_bak_root_key ;;
    disable-ssh-password-auth) cmd_disable_ssh_password_auth ;;
    enable-ssh-password-auth) cmd_enable_ssh_password_auth ;;
    revoke-ws-key) cmd_revoke_ws_key ;;
    restore-ws-key) cmd_restore_ws_key ;;
    patch-sim-web-01) cmd_patch_sim_web_01 ;;
    restore-sim-web-01) cmd_restore_sim_web_01 ;;
    remove-web-app-cred) cmd_remove_web_app_cred ;;
    restore-web-app-cred) cmd_restore_web_app_cred ;;
    restore-db-access) cmd_restore_db_access ;;
    restore-core-access) cmd_restore_core_access ;;
    -h | --help | help) usage; exit 0 ;;
    *)
      echo "[lab-remediate] Неизвестная команда: $command" >&2
      usage
      exit 1
      ;;
  esac
}

main "$@"
