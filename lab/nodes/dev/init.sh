#!/usr/bin/env bash
set -euo pipefail

if ! id -u ops >/dev/null 2>&1; then
  useradd -m -s /bin/bash ops
fi

# Baseline weakness: ops has the same random password on dev and bak (group grp-ops-01).
if [[ -n "${LAB_OPS_LOGIN:-}" ]]; then
  printf 'ops:%s\n' "$LAB_OPS_LOGIN" | chpasswd
fi

mkdir -p /etc/lab-keys
if [[ -f /etc/lab-keys-src/dev.pub ]]; then
  cp /etc/lab-keys-src/dev.pub /etc/lab-keys/dev.pub
  chmod 0644 /etc/lab-keys/dev.pub
fi

mkdir -p /home/ops/.ssh
if [[ -f /etc/lab-keys-src/ws.pub ]]; then
  cp /etc/lab-keys-src/ws.pub /home/ops/.ssh/authorized_keys
fi
chown -R ops:ops /home/ops/.ssh
chmod 0700 /home/ops/.ssh
if [[ -f /home/ops/.ssh/authorized_keys ]]; then
  chmod 0600 /home/ops/.ssh/authorized_keys
fi

mkdir -p /run/sshd /etc/ssh/sshd_config.d
if [[ -f /etc/ssh/sshd_config ]] && ! grep -qE '^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; then
  tmp_cfg="$(mktemp)"
  printf 'Include /etc/ssh/sshd_config.d/*.conf\n' > "$tmp_cfg"
  cat /etc/ssh/sshd_config >> "$tmp_cfg"
  mv "$tmp_cfg" /etc/ssh/sshd_config
fi

cat <<'EOF' > /etc/ssh/sshd_config.d/10-lab-node.conf
Port 22
PubkeyAuthentication yes
PasswordAuthentication no
PermitRootLogin no
EOF

ssh-keygen -A >/dev/null 2>&1 || true
