# PROGRESS.md — Текущее состояние проекта

- **Дата обновления:** 2026-12-23
- **Текущий этап:** Волна 0 завершена (`E0-1`, `E0-2`), переход к Волне 1 (`E1-1`, `E1-2`, `E2-1`, `E3-1`, `E5-1`)
- **Последний рабочий коммит:** Wave 0 (конфиги `config/*.yaml` и Pydantic/OpenAPI контракты `/api/v1`)

## Инвентаризация репозитория (по разделу 0 SPEC.md)
- **Готово и проверено:**
  - `SPEC.md` (актуальная редакция v1.0 от 23.12.2026), `ARCH.md`, `TASKS.md`, `PROGRESS.md`, `.gitignore`.
  - `config/inventory.yaml`, `config/weights.yaml`, `config/catalog.yaml` (6 узлов, 3 сети, цели `db_any`/`db_admin`, рабочие операции `web_health`/`backup_verify`, веса `{1,2,3}`, каталог допустимых и запрещённых мер).
  - `backend/contracts/*` + `backend/contracts/openapi_v1.json` + `backend/pyproject.toml` (все схемы `/api/v1`, защита от секретов T19, серверный вердикт раунда).
  - `tests/test_contracts.py` (8 тестов) + `scripts/check.sh fast` (YAML + ruff + mypy + pytest).
- **Есть, но не проверено / справочное:**
  - `prototypes/*.html` — ранние макеты (не входят в релиз).
- **Отсутствует (следующие шаги):**
  - Волна 1: `lab/` + `docker-compose.yml` + `scripts/reset_lab.sh` (`E1-1`, `E1-2`), `backend/snapshots/db.py` (`E2-1`), `backend/model/` (`E3-1`), `frontend/src/utils/duration.ts` (`E5-1`, локальная Qwen).
  - Волны 2–5: `backend/snapshots/service.py`, `backend/plans/`, `backend/api/`, `frontend/`, тесты `T01–T20`, 3 живые репетиции.

## Как проверить прямо сейчас
```bash
./scripts/check.sh fast
```

## Текущий блокер
- Нет блокеров.

## Следующий шаг
- **Волна 1 (параллельно, без пересечения файлов):**
  - `E1-1`: `lab/base/*`, `lab/agent/*` (субагент)
  - `E1-2`: `lab/nodes/*`, `lab/services/*`, `docker-compose.yml`, `scripts/reset_lab.sh` (субагент)
  - `E2-1`: `backend/snapshots/db.py`, `backend/snapshots/migrations.sql` (субагент)
  - `E3-1`: `backend/model/*` (движок модели И/ИЛИ + баллы без двойного учёта, оркестратор + аудит)
  - `E5-1`: `frontend/src/utils/duration.ts` + тесты (карточка + `git worktree` для локальной `Qwen4-35B` через Aider)

## Среда, GitHub и контекст для оркестратора
- **Локальная ОС и версии:** Linux, Docker `29.10.0`, Docker Compose `5.8.0`, Python `3.14.10` (`.venv` с pydantic/fastapi/ruff/mypy/pytest; в контейнерах `python:3.12-slim`), Node `20.20.2` (в контейнере сборки фронта `node:22-alpine`).
- **GitHub:** `https://github.com/BekarysXst/attack-paths.git` (приватный, `main`, `gh` CLI авторизован под `BekarysXst`).
- **Локальная Qwen4-35B:** изолированные карточки (`E5-1`, `E3-2`, `E4-2`) строго в отдельном `git worktree`, контракты — только для чтения, максимум 1 возврат.
- **Усиление агента узлов:** в обезличенном отчёте узла (`E1-1`) собирать реальный порт SSH и `PasswordAuthentication` через `sshd -T`, а также опции `from=` в `authorized_keys` (никаких секретов и `/etc/shadow`).
- **Правило общения с пользователем:** всегда коротко, с `TL;DR` сверху, на простом человеческом языке без лишнего жаргона.
