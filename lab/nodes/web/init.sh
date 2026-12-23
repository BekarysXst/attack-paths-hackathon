#!/usr/bin/env bash
set -euo pipefail

if ! id -u ops >/dev/null 2>&1; then
  useradd -m -s /bin/bash ops
fi

mkdir -p /etc/lab-keys
if [[ -f /etc/lab-keys-src/web.pub ]]; then
  cp /etc/lab-keys-src/web.pub /etc/lab-keys/web.pub
  chmod 0644 /etc/lab-keys/web.pub
fi
