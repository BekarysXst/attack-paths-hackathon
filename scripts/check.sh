#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-fast}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# Prefer local project virtualenv if present
if [[ -d "$ROOT_DIR/.venv/bin" ]]; then
  export PATH="$ROOT_DIR/.venv/bin:$PATH"
fi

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
while IFS= read -r script; do
  bash -n "$script"
done < <(find scripts lab -name '*.sh')
echo "[OK] Shell scripts syntax valid"

# 3. YAML config validation (when config/ and backend/contracts/ exist)
if [[ -d config && -d backend/contracts ]]; then
  python3 - <<'PY'
from pathlib import Path
from backend.contracts import load_catalog_config, load_inventory_config, load_weights_config
root = Path(".")
load_inventory_config(root / "config" / "inventory.yaml")
load_weights_config(root / "config" / "weights.yaml")
load_catalog_config(root / "config" / "catalog.yaml")
print("[OK] YAML configs validated against Pydantic schemas")
PY
fi

# 4. Backend checks (activate once backend/ exists)
if [[ -d backend ]]; then
  if command -v ruff >/dev/null 2>&1; then
    ruff check --config backend/pyproject.toml backend tests lab
    echo "[OK] ruff check"
  else
    echo "FAIL: ruff not available" >&2
    exit 1
  fi

  if command -v mypy >/dev/null 2>&1; then
    mypy --config-file backend/pyproject.toml backend
    echo "[OK] mypy check"
  else
    echo "FAIL: mypy not available" >&2
    exit 1
  fi

  if command -v pytest >/dev/null 2>&1 && [[ -d tests ]]; then
    PYTHONPATH="$ROOT_DIR" pytest -c backend/pyproject.toml --rootdir="$ROOT_DIR" -q tests
    echo "[OK] pytest"
  else
    echo "FAIL: pytest not available" >&2
    exit 1
  fi
fi

# 5. Frontend checks (activate once frontend/package.json exists)
if [[ -f frontend/package.json ]]; then
  if [[ -d frontend/node_modules ]]; then
    (cd frontend && npm run typecheck)
    echo "[OK] frontend typecheck"
    (cd frontend && npm run lint)
    echo "[OK] frontend lint"
    (cd frontend && npm test -- --run)
    echo "[OK] frontend unit tests"
    if [[ "$MODE" == "full" ]]; then
      (cd frontend && npm run build)
      echo "[OK] frontend build"
    fi
  else
    echo "WARN: frontend/node_modules not installed yet"
  fi
fi

if [[ "$MODE" == "full" ]]; then
  if [[ -f docker-compose.yml ]]; then
    # Secrets are not needed to validate the file, so a clean clone gets throwaway values.
    dummy_env="$(mktemp)"
    trap 'rm -f "$dummy_env"' EXIT
    sed -n 's/^\([A-Z_]*\)=$/\1=check-only/p' .env.example > "$dummy_env"
    docker compose --env-file "$dummy_env" config -q
    echo "[OK] docker compose config valid"
  fi
  echo "[OK] full check completed"
else
  echo "[OK] fast check completed"
fi
