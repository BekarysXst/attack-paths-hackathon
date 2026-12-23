# PROGRESS.md — Текущее состояние проекта

- **Дата обновления:** 2026-12-23
- **Текущий этап:** Волна 2 принята (`E2-2`, `E3-2`, `E4-1`, `E4-2`, `E6-1`), запущена Волна 3+4 (`E2-3`/`E5-2`, `E6-2`, `E6-3`, `E6-4`); ожидается `E5-1` от локальной Qwen
- **Последний рабочий коммит:** Wave 2 (сервисы снимков/фактов, решатель планов, 33 модульных теста T03–T12/T16/T19, оффлайн-каркас frontend)

## Инвентаризация репозитория (по разделу 0 SPEC.md)
- **Готово и проверено (`./scripts/check.sh full` зелёный, 33 passed):**
  - Волна 0: `config/*.yaml`, `backend/contracts/*`, `openapi_v1.json`, `tests/test_contracts.py`.
  - Волна 1: `lab/base/*`, `lab/agent/*`, `lab/nodes/*`, `lab/services/*`, `docker-compose.yml`, `scripts/reset_lab.sh`, `backend/snapshots/{db.py,migrations.sql}`, `backend/model/engine.py`.
  - Волна 2: `backend/snapshots/{facts.py,service.py}` + `tests/test_snapshots_service.py` (T08, T09, T19), `backend/plans/solver.py` + `tests/test_plans.py` (T10, T11 А/Б/В/Г, T12, T16), `tests/test_model.py` (T03–T07, включая 2+1+3=6), каркас `frontend/` (React 18 + TS + Vite, светлая тема, API-клиент, опрос 1с/5с без очистки графа, `TopBar`, 0 CDN, билд 868ms).
- **В работе:**
  - `E5-1` (локальная `Qwen4-35B`): `frontend/src/utils/duration.ts` + тесты.
  - Волна 3/4 (параллельно, 0 пересечений файлов):
    - `E2-3` + `E5-2`: `backend/api/*` + `backend/Dockerfile` + `tests/test_api.py`
    - `E6-2`: `frontend/src/views/LabMapView.tsx`
    - `E6-3`: `frontend/src/views/PathsView.tsx` + `PathFlowSvg.tsx` + `PlanPanel.tsx`
    - `E6-4`: `frontend/src/views/CompareView.tsx` + `FactsView.tsx`
- **Осталось до финала:**
  - `E6-5` (`RoundView.tsx` + подключение всех экранов в `App.tsx` с `duration.ts` от Qwen)
  - Волна 5: полный `docker compose --profile app up -d --build`, сквозная проверка `T01–T20`, 3 живые репетиции раунда жюри, финальный `README.md` и сценарий защиты.

## Как проверить прямо сейчас
```bash
./scripts/check.sh full
./scripts/reset_lab.sh
```

## Текущий блокер
- Нет блокеров.
