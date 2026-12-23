# PROGRESS.md — Текущее состояние проекта

- **Дата обновления:** 2026-12-23
- **Текущий этап:** Волны 0–4 полностью выполнены и проверены (`./scripts/check.sh full` зелёный: 44 pytest + 13 vitest = 57 тестов), переход к Волне 5 (`E7-1`, `E7-2`, `E7-3` — живой Docker Compose стек, T01–T20, 3 репетиции раунда жюри, финальный README и сценарий защиты)
- **Последний рабочий коммит:** Waves 3–4 (FastAPI `/api/v1`, ops_runner, все 5 экранов UI, интеграция E5-1 от Qwen)

## Инвентаризация репозитория
- **Готово и проверено (57 автотестов, 0 ошибок):**
  - Волна 0: `config/*.yaml`, `backend/contracts/*`, `openapi_v1.json`.
  - Волна 1: `lab/` (6 узлов, агент `sshd -T` / `authorized_keys` / `from=` / изоляция `mgmt`), `docker-compose.yml`, `scripts/reset_lab.sh`, `backend/snapshots/db.py`, `backend/model/engine.py`.
  - Волна 2: `backend/snapshots/{facts,service}.py`, `backend/plans/solver.py`, `tests/test_model.py`, `tests/test_plans.py`, каркас `frontend/`.
  - Волны 3–4: `backend/api/*` + `backend/Dockerfile` + `tests/test_api.py`, `frontend/src/utils/duration.ts` + `duration.test.ts` (E5-1 от Qwen4-35B), все 5 экранов UI (`PathsView`, `LabMapView`, `CompareView`, `FactsView`, `RoundView`).
- **Волна 5 (выполняется сейчас):**
  - `E7-1`: полный запуск `docker compose up -d --build`, сквозная приёмка T01–T20 (включая живую проверку T02, T13, T14, T18, T20).
  - `E7-2`: 3 независимые живые репетиции раунда жюри после сброса стенда с фиксацией всех фактических времён (мсек).
  - `E7-3`: финальный `README.md`, допущения модели, сценарий защиты, визуальная проверка `1366×768` / `1920×1080`.

## Как проверить прямо сейчас
```bash
./scripts/check.sh full
docker compose up -d --build
```

## Текущий блокер
- Нет блокеров.
