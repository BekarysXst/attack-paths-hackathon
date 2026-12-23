#!/usr/bin/env bash
set -euo pipefail

# Manual remediation & rollback script invoked explicitly by operator via `docker exec`.
# Never executed automatically by the application (SPEC 6, AUTO_REMEDIATE=false).

SSHD_CONFIG="/etc/ssh/sshd_config"
SSHD_CONFIG_D="/etc/ssh/sshd_config.d"
LAB_KEYS_DIR="/etc/lab-keys"
LAB_KEYS_SRC_DIR="/etc/lab-keys-src"
BACKUP_DIR="/etc/lab-keys/backups"
STATE_DIR="/var/lib/lab-state"

mkdir -p "$BACKUP_DIR" "$STATE_DIR"

usage() {
  cat >&2 <<'EOF'
Usage: lab-remediate.sh <subcommand>

Supported subcommands:
  restrict-ssh-user         Restrict sshd ListenAddress to mgmt/core (exclude user 172.29.0.0/24)
  restore-ssh-user          Restore sshd ListenAddress to all interfaces
  revoke-bak-root-key       Revoke bak public key from /root/.ssh/authorized_keys
  restore-bak-root-key      Restore bak public key to /root/.ssh/authorized_keys
  disable-ssh-password-auth Set PasswordAuthentication no in sshd_config
  enable-ssh-password-auth  Set PasswordAuthentication yes in sshd_config
  revoke-ws-key             Revoke ws public key from authorized_keys
  restore-ws-key            Restore ws public key to authorized_keys
  patch-sim-web-01          Deactivate simulated vulnerability SIM-WEB-01 state on web
  restore-sim-web-01        Restore simulated vulnerability SIM-WEB-01 state on web
  remove-web-app-cred       Remove debug credential web->app:22 state on web
  restore-web-app-cred      Restore debug credential web->app:22 state on web
  restore-db-access         Restore db:5432 and ssh:22 access on db
  restore-core-access       Restore core network access on bak
EOF
}

reload_sshd() {
  sshd -t
  if [[ -f /var/run/sshd.pid ]]; then
    local pid
    pid="$(cat /var/run/sshd.pid 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill -HUP "$pid"
      return 0
    fi
  fi
  if pgrep -x sshd >/dev/null 2>&1; then
    pkill -HUP -x sshd || true
  else
    /usr/sbin/sshd
  fi
}

update_sshd_directives() {
  # Usage: update_sshd_directives KEY_TO_REMOVE_REGEX NEW_LINES_NEWLINE_SEPARATED
  local remove_regex="$1"
  local new_block="$2"

  # Ensure drop-in files do not shadow main sshd_config directives (first-match-wins).
  if [[ -d "$SSHD_CONFIG_D" ]]; then
    local f
    for f in "$SSHD_CONFIG_D"/*.conf; do
      [[ -e "$f" ]] || continue
      python3 - "$f" "$remove_regex" <<'PY'
import re, sys
from pathlib import Path

path = Path(sys.argv[1])
pattern = re.compile(sys.argv[2], re.IGNORECASE)
lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
filtered = [line for line in lines if not pattern.match(line.strip())]
path.write_text("\n".join(filtered) + ("\n" if filtered else ""), encoding="utf-8")
PY
    done
  fi

  python3 - "$SSHD_CONFIG" "$remove_regex" "$new_block" <<'PY'
import re, sys
from pathlib import Path

path = Path(sys.argv[1])
pattern = re.compile(sys.argv[2], re.IGNORECASE)
new_block = sys.argv[3].strip()

lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
filtered = [line for line in lines if not pattern.match(line.strip())]

if new_block:
    new_lines = new_block.splitlines()
    insert_idx = len(filtered)
    for idx, line in enumerate(filtered):
        if re.match(r"^\s*Match\b", line, re.IGNORECASE):
            insert_idx = idx
            break
    filtered = filtered[:insert_idx] + new_lines + filtered[insert_idx:]

path.write_text("\n".join(filtered) + "\n", encoding="utf-8")
PY
}

revoke_key_from_file() {
  local auth_file="$1"
  local owner="$2"
  local backup_file="$3"
  local pub_hint_pattern="$4"
  local pub_key_file="$5"

  if [[ ! -f "$auth_file" ]]; then
    echo "[lab-remediate] $auth_file does not exist, nothing to revoke"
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
    print(f"[lab-remediate] Revoked {len(removed)} key(s) from {auth_path}")
else:
    print(f"[lab-remediate] No matching key found in {auth_path} (already revoked)")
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
    echo "[lab-remediate] No backup or public key found to restore into $auth_file" >&2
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
print(f"[lab-remediate] Restored {added} key(s) to {auth_path}")
PY

  chown "$owner" "$auth_file"
  chmod 600 "$auth_file"
}

cmd_restrict_ssh_user() {
  local addrs
  addrs="$(ip -4 -o addr show | awk '{print $4}' | cut -d/ -f1 | grep -E '^(172\.28\.|172\.30\.)' || true)"
  if [[ -z "$addrs" ]]; then
    addrs=$'172.28.0.14\n172.30.0.14'
  fi

  local block="AddressFamily inet"
  while IFS= read -r ip; do
    [[ -n "$ip" ]] && block+=$'\n'"ListenAddress $ip"
  done <<< "$addrs"

  update_sshd_directives '^(ListenAddress|AddressFamily)\b' "$block"
  reload_sshd
  echo "[lab-remediate] sshd restricted to non-user interfaces"
}

cmd_restore_ssh_user() {
  update_sshd_directives '^(ListenAddress|AddressFamily)\b' ""
  reload_sshd
  echo "[lab-remediate] sshd ListenAddress restored to all interfaces"
}

cmd_disable_ssh_password_auth() {
  update_sshd_directives '^PasswordAuthentication\b' "PasswordAuthentication no"
  reload_sshd
  echo "[lab-remediate] PasswordAuthentication set to no"
}

cmd_enable_ssh_password_auth() {
  update_sshd_directives '^PasswordAuthentication\b' "PasswordAuthentication yes"
  reload_sshd
  echo "[lab-remediate] PasswordAuthentication set to yes"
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
  echo "[lab-remediate] SIM-WEB-01 patched"
}

cmd_restore_sim_web_01() {
  rm -f "$STATE_DIR/sim-web-01.patched"
  printf "true\n" > "$STATE_DIR/sim-web-01.enabled"
  echo "[lab-remediate] SIM-WEB-01 restored"
}

cmd_remove_web_app_cred() {
  printf "removed\n" > "$STATE_DIR/cred-web-app-ssh.removed"
  for candidate in /home/ops/.ssh/web_app_debug /home/ops/.ssh/web_app_debug.pub "$STATE_DIR/cred-web-app-ssh.json"; do
    if [[ -f "$candidate" ]]; then
      cp -f "$candidate" "$BACKUP_DIR/$(basename "$candidate").bak"
      rm -f "$candidate"
    fi
  done
  echo "[lab-remediate] web->app debug credential removed"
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
  echo "[lab-remediate] web->app debug credential restored"
}

cmd_restore_db_access() {
  rm -f "$STATE_DIR/db-access-blocked"
  update_sshd_directives '^(ListenAddress|AddressFamily)\b' ""
  reload_sshd
  if command -v iptables >/dev/null 2>&1; then
    iptables -D INPUT -p tcp --dport 5432 -j DROP 2>/dev/null || true
    iptables -D INPUT -p tcp --dport 22 -j DROP 2>/dev/null || true
  fi
  if [[ -f /etc/lab-node/service.sh ]] && ! ss -tln | grep -q ':5432\b'; then
    bash /etc/lab-node/service.sh &
  fi
  echo "[lab-remediate] db:5432 and ssh:22 access restored"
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
  echo "[lab-remediate] core network access restored"
}

main() {
  if [[ $# -ne 1 ]]; then
    usage
    exit 1
  fi

  case "$1" in
    restrict-ssh-user) cmd_restrict_ssh_user ;;
    restore-ssh-user) cmd_restore_ssh_user ;;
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
    -h|--help|help) usage; exit 0 ;;
    *)
      echo "[lab-remediate] Unknown subcommand: $1" >&2
      usage
      exit 1
      ;;
  esac
}

main "$@"
