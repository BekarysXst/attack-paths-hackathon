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
  echo "[entrypoint] Running /etc/lab-node/init.sh"
  bash /etc/lab-node/init.sh
  touch "$SEEDED"
fi

# 2. Start sshd if enabled for this node
ENABLE_SSHD="${ENABLE_SSHD:-true}"
case "${ENABLE_SSHD,,}" in
  true|1|yes)
    if ! pgrep -x sshd >/dev/null 2>&1; then
      sshd -t
      /usr/sbin/sshd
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
  # The node token is for the agent only.
  env -u AGENT_TOKEN bash /etc/lab-node/service.sh &
  sleep 0.2
fi

# 4. Run anonymized state push-agent in foreground
exec python3 /usr/local/bin/lab-agent.py
