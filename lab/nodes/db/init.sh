#!/usr/bin/env bash
set -euo pipefail

mkdir -p /etc/lab-keys /tmp/lab-db
if [[ -f /etc/lab-keys-src/db.pub ]]; then
  cp /etc/lab-keys-src/db.pub /etc/lab-keys/db.pub
  chmod 0644 /etc/lab-keys/db.pub
fi

mkdir -p /root/.ssh
if [[ -f /etc/lab-keys-src/bak.pub ]]; then
  cp /etc/lab-keys-src/bak.pub /root/.ssh/authorized_keys
fi
chown -R root:root /root/.ssh
chmod 0700 /root/.ssh
if [[ -f /root/.ssh/authorized_keys ]]; then
  chmod 0600 /root/.ssh/authorized_keys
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
PermitRootLogin prohibit-password
EOF

ssh-keygen -A >/dev/null 2>&1 || true
