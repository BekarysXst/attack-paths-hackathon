#!/usr/bin/env bash
set -euo pipefail

mkdir -p /var/run/sshd /var/lib/lab-state /etc/lab-keys /etc/lab-keys/backups /home/ops/.ssh /root/.ssh
chmod 755 /var/run/sshd /var/lib/lab-state /etc/lab-keys /etc/lab-keys/backups
chmod 700 /home/ops/.ssh /root/.ssh
chown -R ops:ops /home/ops/.ssh

if [[ -f /home/ops/.ssh/authorized_keys ]]; then
  chown ops:ops /home/ops/.ssh/authorized_keys
  chmod 600 /home/ops/.ssh/authorized_keys
fi

if [[ -f /root/.ssh/authorized_keys ]]; then
  chown root:root /root/.ssh/authorized_keys
  chmod 600 /root/.ssh/authorized_keys
fi

if [[ ! -f /etc/ssh/ssh_host_ed25519_key ]] && [[ ! -f /etc/ssh/ssh_host_rsa_key ]]; then
  ssh-keygen -A
fi

# 1. Node-specific initialization (authorized_keys, sshd overrides, state flags, etc.)
# Only on the first start: a restarted node must keep applied measures and manual changes.
# scripts/reset_lab.sh recreates the container, so the baseline is seeded again there.
SEEDED=/var/lib/lab-state/seeded
if [[ -f /etc/lab-node/init.sh && ! -f "$SEEDED" ]]; then
  # The node's own key pair: the private half never leaves this node.
  if [[ -f /etc/lab-own-key/id_ed25519 ]]; then
    install -o ops -g ops -m 0600 /etc/lab-own-key/id_ed25519 /home/ops/.ssh/id_ed25519
    install -o ops -g ops -m 0644 /etc/lab-own-key/id_ed25519.pub /home/ops/.ssh/id_ed25519.pub
  fi
  # Saved access to the database: a real file, as on a real server.
  if [[ -n "${DB_LOGIN:-}" && -n "${DB_LOGIN_FILE:-}" ]]; then
    install -d -o ops -g ops -m 0700 "$(dirname "$DB_LOGIN_FILE")"
    install -o ops -g ops -m 0600 /dev/null "$DB_LOGIN_FILE"
    printf '%s\n' "$DB_LOGIN" > "$DB_LOGIN_FILE"
  fi
  echo "[entrypoint] Running /etc/lab-node/init.sh"
  bash /etc/lab-node/init.sh
  # Rejected keys are logged with their fingerprints: this is how a decoy key raises an alarm.
  echo "LogLevel VERBOSE" > /etc/ssh/sshd_config.d/90-lab-log.conf
  touch "$SEEDED"
fi

# 2. Start sshd if enabled for this node
ENABLE_SSHD="${ENABLE_SSHD:-true}"
case "${ENABLE_SSHD,,}" in
  true|1|yes)
    if ! pgrep -x sshd >/dev/null 2>&1; then
      sshd -t
      /usr/sbin/sshd -E /var/log/lab-sshd.log
      echo "[entrypoint] sshd started"
    fi
    ;;
  *)
    echo "[entrypoint] sshd disabled (ENABLE_SSHD=${ENABLE_SSHD})"
    ;;
esac

# 3. Start node application service in background if provided
if [[ -f /etc/lab-node/service.sh ]]; then
  echo "[entrypoint] Starting /etc/lab-node/service.sh"
  # The node token is for the agent only; services read the saved login from its file.
  env -u AGENT_TOKEN -u LAB_OPS_LOGIN -u DB_LOGIN bash /etc/lab-node/service.sh &
  sleep 0.2
fi

# 4. Run anonymized state push-agent in foreground
exec env -u LAB_OPS_LOGIN -u DB_LOGIN -u DB_APP_LOGIN -u DB_BACKUP_LOGIN \
  python3 /usr/local/bin/lab-agent.py
