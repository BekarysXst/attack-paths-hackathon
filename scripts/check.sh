#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-fast}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== check.sh ($MODE) ==="

# 1. Core documentation & structure gate
for req in SPEC.md ARCH.md TASKS.md PROGRESS.md; do
  if [[ ! -f "$req" ]]; then
    echo "FAIL: missing required file $req" >&2
    exit 1
  fi
done
echo "[OK] Core governance docs present"

# 2. Shell script syntax check
bash -n scripts/check.sh
echo "[OK] scripts/check.sh syntax valid"

# 3. Backend checks (activate once backend/ exists)
if [[ -d backend ]]; then
  if command -v ruff >/dev/null 2>&1; then
    ruff check backend tests
    echo "[OK] ruff check"
  else
    echo "WARN: ruff not installed on host (will run inside container)"
  fi
  if command -v pytest >/dev/null 2>&1 && [[ -d tests ]]; then
    pytest -q tests
    echo "[OK] pytest"
  fi
fi

# 4. Frontend checks (activate once frontend/package.json exists)
if [[ -f frontend/package.json ]]; then
  echo "[INFO] frontend detected — typecheck/lint/build hooks ready"
fi

if [[ "$MODE" == "full" ]]; then
  if [[ -f docker-compose.yml ]]; then
    docker compose config -q
    echo "[OK] docker compose config valid"
  fi
  echo "[OK] full check completed"
else
  echo "[OK] fast check completed"
fi
