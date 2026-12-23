# PROGRESS.md — Текущее состояние проекта

- **Дата обновления:** 2026-12-23
- **Текущий этап:** Волна 1 принята (`E1-1`, `E1-2`, `E2-1`, `E3-1`), запущена Волна 2 (`E2-2`, `E4-1`, `E6-1`); ожидается `E5-1` от локальной Qwen
- **Последний рабочий коммит:** Wave 1 (живой 6-узловой стенд, агент отчётов, SQLite+WAL, движок модели)

## Инвентаризация репозитория (по разделу 0 SPEC.md)
- **Готово и проверено:**
  - Волна 0: `config/{inventory,weights,catalog}.yaml`, `backend/contracts/*`, `openapi_v1.json`, `tests/test_contracts.py`.
  - `E1-1`: `lab/base/{Dockerfile,entrypoint.sh,lab-remediate.sh}`, `lab/agent/agent.py` (обезличенные отчёты, `sshd -T`, `authorized_keys` + `from=`, проверка изоляции `mgmt`, без секретов и `/etc/shadow`).
  - `E1-2`: `lab/nodes/*`, `lab/services/{db,app,web,backup}_service.py`, `docker-compose.yml` (`ip_forward=0`), `scripts/reset_lab.sh`. **Проверено в живом Docker:** 6/6 узлов, `web_health` OK, `backup_verify` OK, `mgmt_isolation_ok=True` на всех 6 узлах.
  - `E2-1`: `backend/snapshots/{db.py,migrations.sql}`, `tests/test_snapshots_db.py` (WAL, триггеры неизменяемости снимков/отчётов, идемпотентность проверок, монотонный таймер раунда).
  - `E3-1`: `backend/model/engine.py` — проверено на живых отчётах 6 контейнеров: `db_any` даёт 3 минимальных пути, `db_admin` — 1 минимальный путь, 0 ложных условных путей.
- **В работе:**
  - `E5-1` (локальная `Qwen4-35B` на удалённом устройстве): `frontend/src/utils/duration.ts` + тесты.
  - Волна 2: `E2-2` (`backend/snapshots/service.py`, `facts.py`), `E4-1` (`backend/plans/solver.py`), `E6-1` (каркас `frontend/` + API-клиент + `TopBar`).
- **Отсутствует (следующие волны):**
  - Волна 2 (тесты): `E3-2` (`tests/test_model.py`, T03–T07).
  - Волна 3: `E2-3` (`backend/api/*`), `E4-2` (`tests/test_plans.py`), `E6-2` (`LabMapView.tsx`).
  - Волна 4: `E6-3` (`PathsView`), `E6-4` (`CompareView`, `FactsView`), `E6-5` (`RoundView`), `E5-2` (`ops_runner.py`, `test_api.py`).
  - Волна 5: полная сборка, `T01–T20`, 3 живые репетиции, `README.md`.

## Как проверить прямо сейчас
```bash
./scripts/check.sh full
./scripts/reset_lab.sh
```

## Текущий блокер
- Нет блокеров.

## Следующий шаг
- Принять результаты Волны 2 (`E2-2`, `E4-1`, `E6-1`), интегрировать `E5-1` от Qwen, затем запустить Волну 3 (`E2-3`, `E4-2`, `E6-2`).
